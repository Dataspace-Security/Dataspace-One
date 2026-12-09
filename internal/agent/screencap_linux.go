//go:build linux

package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// screenCapture watches for screenshots being saved on the filesystems
// holding home folders (a fanotify notification group: nothing waits on
// it), and hands each to the decision loop as a screenshot observation; the
// image is read with OCR there. A Block verdict moves the saved file into
// the quarantine vault (shouldQuarantine). The capture itself already
// happened and an image only copied to the clipboard is not seen.
func (a *Agent) screenCapture(ctx context.Context) error {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	n := 0
	for _, mp := range verdict.HomeMounts() {
		if unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_MOUNT, unix.FAN_CLOSE_WRITE, unix.AT_FDCWD, mp) == nil {
			n++
		}
	}
	if n == 0 {
		return errors.New("no home filesystem could be marked")
	}
	a.log.Info("screenshot watch active", "mounts", n)
	own := int32(os.Getpid())
	buf := make([]byte, 32<<10)
	for ctx.Err() == nil {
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
		got, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		for off := 0; off+24 <= got; {
			evLen := int(binary.NativeEndian.Uint32(buf[off:]))
			evFD := int32(binary.NativeEndian.Uint32(buf[off+16:]))
			pid := int32(binary.NativeEndian.Uint32(buf[off+20:]))
			if evLen < 24 {
				break
			}
			if evFD >= 0 {
				if pid != own {
					a.noteScreenshot(evFD, pid)
				}
				unix.Close(int(evFD))
			}
			off += evLen
		}
	}
	return nil
}

func (a *Agent) noteScreenshot(evFD, pid int32) {
	path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(evFD)))
	if err != nil {
		return
	}
	path = strings.TrimSuffix(path, " (deleted)")
	exe, _ := os.Readlink("/proc/" + strconv.Itoa(int(pid)) + "/exe")
	if !verdict.IsScreenshot(exe, path) {
		return
	}
	var st unix.Stat_t
	if unix.Fstat(int(evFD), &st) != nil || st.Size == 0 {
		return
	}
	obs := collector.Observation{
		Channel: collector.ChannelScreenshot, Operation: "capture", OccurredAt: time.Now().UTC(),
		Actor:       collector.Actor{User: verdict.UserOf(pid), Process: exe},
		Object:      collector.Object{Path: path, Size: st.Size},
		Destination: collector.Destination{Kind: "internal"},
	}
	go a.handle(obs)
}
