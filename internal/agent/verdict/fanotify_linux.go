//go:build linux

package verdict

// Linux user-mode enforcement with fanotify permission events. No kernel
// module.
//
// Facts this file relies on (verify against fanotify(7) before changing it):
//
//   - fanotify_init with FAN_CLASS_CONTENT and marking with permission events
//     needs CAP_SYS_ADMIN. Without it init or the first mark fails with EPERM
//     and we return ErrEnforcerUnavailable; the agent keeps monitoring.
//   - FAN_OPEN_PERM fires when a process opens a file on a marked mount and
//     blocks that process until we answer FAN_ALLOW or FAN_DENY. The event
//     gives us a file descriptor to the file, the opener's pid and the event
//     mask. It gives us NO open flags and NO destination.
//   - Consequence: write-to-USB cannot be judged at open time, because the
//     file is empty at that moment and the destination is unknown. That path
//     is NOT covered here. What is covered is opening an EXISTING file that
//     lives on a removable or network mount.
//   - Closing the group fd, or the process dying, makes the kernel allow
//     every pending and future event. That is inherent fail-open: an agent
//     crash can never leave a process blocked.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// StartLocalEnforcer marks removable and network mounts for permission events
// and answers them through srv until ctx ends. It blocks.
//
// It returns ErrEnforcerUnavailable (wrapping the errno) when fanotify cannot
// be initialised or the very first mark is refused with EPERM, ENOSYS, EINVAL
// or ENOTSUP, and in that case never calls srv.RegisterShim. On a clean
// shutdown it returns nil.
//
// srv.RegisterShim is called only once a mark has succeeded, so ShimAttached
// is true only while a group is initialised and marked. With no removable or
// network mount present it keeps scanning and stays unregistered.
func StartLocalEnforcer(ctx context.Context, srv *Server, log *slog.Logger, opt LocalOptions) error {
	if log == nil {
		log = slog.Default()
	}
	if opt.Rescan <= 0 {
		opt.Rescan = 30 * time.Second
	}

	fd, err := unix.FanotifyInit(
		unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		if unavailableErrno(err) {
			return fmt.Errorf("%w: fanotify_init: %w", ErrEnforcerUnavailable, err)
		}
		return fmt.Errorf("verdict: fanotify_init: %w", err)
	}
	group := &fanotifyGroup{fd: fd}
	// Closing the group makes the kernel allow anything still pending.
	defer group.shutdown()

	mask := uint64(unix.FAN_OPEN_PERM)
	if opt.GateReads {
		mask |= unix.FAN_ACCESS_PERM
	}

	l := newLocalEnforcer(group, mask, log, map[string]string{})
	enforcer := NewEnforcer(EnforcerOptions{
		Server:       srv,
		Log:          log,
		Ctx:          ctx,
		HardDeadline: opt.HardDeadline,
		OwnPID:       int32(os.Getpid()),
		GateReads:    opt.GateReads,
		Resolve:      l.resolve,
	})

	var release func()
	defer func() {
		if release != nil {
			release()
		}
	}()

	marked, firstErr := l.scan()
	if marked == 0 && firstErr != nil && unavailableErrno(firstErr) {
		return fmt.Errorf("%w: fanotify_mark: %w", ErrEnforcerUnavailable, firstErr)
	}
	if marked > 0 {
		release = srv.RegisterShim()
		log.Info("linux enforcement active", "marked_mounts", marked, "gate_reads", opt.GateReads)
	}

	rescan := time.NewTicker(opt.Rescan)
	defer rescan.Stop()

	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
		select {
		case <-rescan.C:
			n, _ := l.scan()
			// A later scan that marks nothing does not unregister: marks
			// vanish with their mount, and the group itself is still live.
			if n > 0 && release == nil {
				release = srv.RegisterShim()
				log.Info("linux enforcement active", "marked_mounts", n)
			}
		default:
		}

		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if _, err := unix.Poll(fds, 500); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("verdict: fanotify poll: %w", err)
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			continue
		}

		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("verdict: fanotify read: %w", err)
		}
		if n > 0 {
			enforcer.dispatch(buf[:n], group)
		}
	}
	return nil
}

// unavailableErrno reports the errnos that mean "this host cannot do this".
func unavailableErrno(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTSUP)
}

// fanotifyGroup owns the group fd and implements permIO. The lock stops a
// late answer from a slow decision being written to a descriptor number the
// process has since reused.
type fanotifyGroup struct {
	mu     sync.RWMutex
	fd     int
	closed bool
}

func (g *fanotifyGroup) respond(eventFD int32, allow bool) error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.closed {
		return errors.New("verdict: fanotify group closed")
	}
	verdict := fanDeny
	if allow {
		verdict = fanAllow
	}
	// struct fanotify_response { __s32 fd; __u32 response; }
	var b [8]byte
	binary.NativeEndian.PutUint32(b[0:4], uint32(eventFD))
	binary.NativeEndian.PutUint32(b[4:8], verdict)
	_, err := unix.Write(g.fd, b[:])
	return err
}

func (g *fanotifyGroup) closeFD(fd int32) { _ = unix.Close(int(fd)) }

func (g *fanotifyGroup) shutdown() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		g.closed = true
		_ = unix.Close(g.fd)
	}
}

// localEnforcer holds the marked-mount table and builds Requests.
type localEnforcer struct {
	group *fanotifyGroup
	mask  uint64
	log   *slog.Logger
	// writable decides, for a gated open on a removable mount, whether the
	// device can be written to at all. nil means "no probe", which opForMount
	// treats as "unknown -> read", so a host that lacks the sysfs layout the
	// probe reads still classifies every open as a read: the covered legacy
	// path.
	writable WritableProbe

	mu     sync.RWMutex
	mounts []markedMount
	users  map[string]string // uid -> user name, "" when unknown
}

// newLocalEnforcer builds the enforcer with the production sysfs writable
// probe; the mount table starts empty and fills on the first scan.
func newLocalEnforcer(group *fanotifyGroup, mask uint64, log *slog.Logger, users map[string]string) *localEnforcer {
	return &localEnforcer{
		group:    group,
		mask:     mask,
		log:      log,
		writable: newSysfsWritableProbe(),
		users:    users,
	}
}

// scan re-reads mountinfo and (re)marks every classified mount. Marking an
// already-marked mount is idempotent. It returns how many mounts are marked
// and the first mark error, if any.
func (l *localEnforcer) scan() (int, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		l.log.Warn("could not read mountinfo; keeping existing marks", "err", err)
		return len(l.snapshot()), err
	}
	all := parseMountInfo(f)
	_ = f.Close()

	var (
		marked   []markedMount
		firstErr error
	)
	for _, m := range all {
		channel, kind, ok := classifyMount(m, isRemovableBlock)
		if !ok {
			continue
		}
		err := unix.FanotifyMark(l.group.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_MOUNT,
			l.mask, unix.AT_FDCWD, m.Point)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			l.log.Warn("could not mark a mount for enforcement", "mount", m.Point, "err", err)
			continue
		}
		marked = append(marked, markedMount{mountPoint: m, Channel: channel, DestKind: kind})
	}

	l.mu.Lock()
	l.mounts = marked
	l.mu.Unlock()
	return len(marked), firstErr
}

func (l *localEnforcer) snapshot() []markedMount {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.mounts
}

// resolve builds the Request for one open. Anything it cannot establish
// returns false, which the Enforcer answers with allow.
//
// Operation is the collector read operation, except for one case: a zero-byte
// open on a removable mount whose device is proven writable is the open that
// is about to create or truncate, so it is classified write and rides the
// write-to-USB channel into the decision layer with every other fact about
// it. Everything else -- a non-empty open, a read-only mount or device, a
// probe that found nothing, or a channel that is not removable -- keeps the
// read classification, because that is the one the blocking path has covered
// all along. A probe that cannot prove the device writable never invents a
// write, which is the fail-open rule opForMount is written around.
func (l *localEnforcer) resolve(pid, evFD int32) (Request, bool) {
	path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(evFD)))
	if err != nil {
		return Request{}, false
	}
	path = strings.TrimSuffix(path, " (deleted)")

	var st unix.Stat_t
	if err := unix.Fstat(int(evFD), &st); err != nil {
		return Request{}, false
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return Request{}, false
	}

	m, ok := lookupMount(path, l.snapshot())
	if !ok {
		return Request{}, false
	}

	req := Request{
		PID:       uint32(pid),
		Channel:   m.Channel,
		Operation: opForMount(m.Channel, m.mountPoint, st.Size == 0, l.writable),
		Path:      path,
		Size:      st.Size,
		DestKind:  m.DestKind,
	}
	if exe, err := os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/exe"); err == nil {
		req.Process = exe
	}
	if uid := uidOf(pid); uid != "" {
		req.SID = uid
		req.User = l.userName(uid)
	}
	return req, true
}

// uidOf reads the real uid from /proc/<pid>/status ("Uid:\t1000\t...").
func uidOf(pid int32) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(int(pid)) + "/status")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				return f[0]
			}
		}
	}
	return ""
}

// userName maps a uid to a name, best effort and cached; empty on failure.
func (l *localEnforcer) userName(uid string) string {
	l.mu.RLock()
	name, ok := l.users[uid]
	l.mu.RUnlock()
	if ok {
		return name
	}
	if u, err := user.LookupId(uid); err == nil {
		name = u.Username
	}
	l.mu.Lock()
	l.users[uid] = name
	l.mu.Unlock()
	return name
}

// isRemovableBlock reports whether a /dev/ block device is removable or sits on
// the USB bus, using sysfs. Best effort: any error is "not removable".
func isRemovableBlock(dev string) bool {
	name := filepath.Base(dev)
	resolved, err := filepath.EvalSymlinks("/sys/class/block/" + name)
	if err != nil {
		return false
	}
	// A partition's removable flag lives on its parent disk.
	for _, dir := range []string{resolved, filepath.Dir(resolved)} {
		if b, err := os.ReadFile(filepath.Join(dir, "removable")); err == nil {
			if strings.TrimSpace(string(b)) == "1" {
				return true
			}
		}
	}
	return strings.Contains(resolved, "/usb")
}
