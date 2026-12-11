//go:build linux

package verdict

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
)

// AppGateOptions configure StartAppGate.
type AppGateOptions struct {
	// Channels reports which of bluetooth and messaging a policy names now;
	// a sender whose channel is off is let through by the prefilter.
	Channels func() map[string]bool
	// HardDeadline overrides the always-allow watchdog (see EnforcerOptions).
	HardDeadline time.Duration
}

// StartAppGate gates the files Bluetooth senders and desktop messaging apps
// open on the filesystems holding people's home folders, until ctx ends.
// Every other process is allowed by the prefilter on the reading goroutine,
// without a decision. Like the mount enforcer it fails open: an error, a
// timeout or overload answers allow.
//
// Needs CAP_SYS_ADMIN; returns ErrEnforcerUnavailable where fanotify
// permission events cannot be had.
func StartAppGate(ctx context.Context, srv *Server, log *slog.Logger, opt AppGateOptions) error {
	if log == nil {
		log = slog.Default()
	}
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		if unavailableErrno(err) {
			return fmt.Errorf("%w: fanotify_init: %w", ErrEnforcerUnavailable, err)
		}
		return fmt.Errorf("verdict: fanotify_init: %w", err)
	}
	group := &fanotifyGroup{fd: fd}
	defer group.shutdown()

	// Before any mount is marked: the kernel answers opens of program and
	// library files itself, so an exec this agent starts can never wait on
	// this agent (execignore_linux.go).
	ignored := ignoreSystemExecs(fd, unix.FAN_OPEN_PERM)

	// marked is shared by the first marking (here) and the rescans, which run
	// on their own goroutine; see below.
	var markMu sync.Mutex
	marked := map[string]bool{}
	mark := func() (int, error) {
		markMu.Lock()
		defer markMu.Unlock()
		f, err := os.Open("/proc/self/mountinfo")
		if err != nil {
			return 0, err
		}
		all := parseMountInfo(f)
		_ = f.Close()
		passwd, _ := os.ReadFile("/etc/passwd")
		var firstErr error
		for _, mp := range appGateMounts(all, passwdHomes(string(passwd)), func(dev string) bool {
			return collectors.ProbeBlockDevice("/sys", dev).Removable
		}) {
			if marked[mp] {
				continue
			}
			if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_MOUNT, unix.FAN_OPEN_PERM, unix.AT_FDCWD, mp); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			marked[mp] = true
		}
		return len(marked), firstErr
	}
	if n, err := mark(); n == 0 {
		if err != nil && unavailableErrno(err) {
			return fmt.Errorf("%w: fanotify_mark: %w", ErrEnforcerUnavailable, err)
		}
		return fmt.Errorf("%w: no home filesystem could be marked (%v)", ErrEnforcerUnavailable, err)
	}
	log.Info("app channel gate active (Bluetooth, messaging apps)", "mounts", len(marked), "system_dirs_ignored", ignored)

	procs := newSenderCache()
	enabled := func(ch string) bool {
		if opt.Channels == nil {
			return true
		}
		return opt.Channels()[ch]
	}
	users := &uidNames{m: map[string]string{}}
	enforcer := NewEnforcer(EnforcerOptions{
		Server:       srv,
		Log:          log,
		Ctx:          ctx,
		HardDeadline: opt.HardDeadline,
		OwnPID:       int32(os.Getpid()),
		Prefilter: func(pid int32) bool {
			s, ok := procs.lookup(pid)
			return ok && enabled(s.Channel)
		},
		Resolve: func(pid, evFD int32) (Request, bool) {
			s, ok := procs.lookup(pid)
			if !ok {
				return Request{}, false
			}
			path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(evFD)))
			if err != nil {
				return Request{}, false
			}
			path = strings.TrimSuffix(path, " (deleted)")
			if !appPathWatched(path) {
				return Request{}, false
			}
			var st unix.Stat_t
			if err := unix.Fstat(int(evFD), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size == 0 {
				return Request{}, false
			}
			exe, _ := os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/exe")
			req := appRequest(s, path, exe, st.Size)
			req.PID = uint32(pid)
			if uid := uidOf(pid); uid != "" {
				req.SID = uid
				req.User = users.name(uid)
			}
			return req, true
		},
	})

	// Rescans run on their own goroutine, never on the reading one. A rescan
	// reads /etc/passwd, which is usually on a marked filesystem: that open is
	// a permission event of our own, and only the reading goroutine answers
	// it (the own-pid allow in Enforcer.handle). Opened from the reader, it
	// waits for an answer only it can give -- the gate froze, and with it
	// every agent goroutine that opened /etc/passwd after it (the heartbeat
	// and the session watch among them).
	rescanDone := make(chan struct{})
	go func() {
		defer close(rescanDone)
		rescan := time.NewTicker(time.Minute)
		defer rescan.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-rescan.C:
				_, _ = mark()
				procs.purge()
			}
		}
	}()
	// Keep answering until the rescan goroutine is gone: it may be in the
	// middle of an open that needs us.
	defer func() {
		for {
			select {
			case <-rescanDone:
				return
			default:
			}
			drainOnce(fd, enforcer, group)
		}
	}()
	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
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

// drainOnce answers whatever is queued, waiting at most 50 ms for it.
func drainOnce(fd int, enforcer *Enforcer, group *fanotifyGroup) {
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if n, err := unix.Poll(fds, 50); err != nil || n == 0 || fds[0].Revents&unix.POLLIN == 0 {
		return
	}
	buf := make([]byte, 64<<10)
	if n, err := unix.Read(fd, buf); err == nil && n > 0 {
		enforcer.dispatch(buf[:n], group)
	}
}

// senderCache remembers, per pid, whether the process is a watched sender:
// one readlink per process rather than per open. Entries live 30 s, so a
// reused pid is re-read soon after.
type senderCache struct {
	mu sync.Mutex
	m  map[int32]senderEntry
}

type senderEntry struct {
	s  appSender
	ok bool
	at time.Time
}

func newSenderCache() *senderCache { return &senderCache{m: map[int32]senderEntry{}} }

func (c *senderCache) lookup(pid int32) (appSender, bool) {
	now := time.Now()
	c.mu.Lock()
	e, hit := c.m[pid]
	c.mu.Unlock()
	if hit && now.Sub(e.at) < 30*time.Second {
		return e.s, e.ok
	}
	exe, err := os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/exe")
	if err != nil {
		return appSender{}, false
	}
	s, ok := senderOf(exe)
	c.mu.Lock()
	c.m[pid] = senderEntry{s: s, ok: ok, at: now}
	c.mu.Unlock()
	return s, ok
}

func (c *senderCache) purge() {
	cut := time.Now().Add(-30 * time.Second)
	c.mu.Lock()
	for pid, e := range c.m {
		if e.at.Before(cut) {
			delete(c.m, pid)
		}
	}
	c.mu.Unlock()
}

// uidNames maps uids to account names, cached.
type uidNames struct {
	mu sync.Mutex
	m  map[string]string
}

func (u *uidNames) name(uid string) string {
	u.mu.Lock()
	n, ok := u.m[uid]
	u.mu.Unlock()
	if ok {
		return n
	}
	if acct, err := user.LookupId(uid); err == nil {
		n = acct.Username
	}
	u.mu.Lock()
	u.m[uid] = n
	u.mu.Unlock()
	return n
}

// HomeMounts are the mounts holding people's home folders and /tmp, as the
// app gate marks them; the screenshot watcher marks the same.
func HomeMounts() []string {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	all := parseMountInfo(f)
	_ = f.Close()
	passwd, _ := os.ReadFile("/etc/passwd")
	return appGateMounts(all, passwdHomes(string(passwd)), func(dev string) bool {
		return collectors.ProbeBlockDevice("/sys", dev).Removable
	})
}

// UserOf is the account name of process pid's real uid, or "".
func UserOf(pid int32) string {
	uid := uidOf(pid)
	if uid == "" {
		return ""
	}
	if acct, err := user.LookupId(uid); err == nil {
		return acct.Username
	}
	return uid
}
