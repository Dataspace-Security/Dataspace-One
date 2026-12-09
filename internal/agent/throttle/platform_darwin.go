//go:build darwin

package throttle

import (
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const processNice = 5

// lowerProcessPriority: on macOS setpriority(PRIO_PROCESS) acts on the whole
// process. A process already nicer is left alone.
func lowerProcessPriority() error {
	if cur, err := unix.Getpriority(unix.PRIO_PROCESS, 0); err == nil && cur >= processNice {
		return nil
	}
	return unix.Setpriority(unix.PRIO_PROCESS, 0, processNice)
}

// setpriority(2) on Darwin: PRIO_DARWIN_THREAD with PRIO_DARWIN_BG puts the
// calling thread in the background band, which lowers its CPU priority and
// throttles its disk and network I/O -- the mode Time Machine and Spotlight
// indexing run in.
const (
	prioDarwinThread = 3
	prioDarwinBG     = 0x1000
)

func enterBackground() error {
	return unix.Setpriority(prioDarwinThread, 0, prioDarwinBG)
}

var hidIdle = regexp.MustCompile(`"HIDIdleTime"\s*=\s*(\d+)`)

// idleTime reads HIDIdleTime, nanoseconds since the last keyboard, mouse or
// trackpad input, from the IOHIDSystem registry entry. It is readable from a
// launch daemon, unlike the per-session APIs.
func idleTime() (time.Duration, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-c", "IOHIDSystem", "-d", "4").Output()
	if err != nil {
		return 0, false
	}
	m := hidIdle.FindSubmatch(out)
	if m == nil {
		return 0, false
	}
	ns, err := strconv.ParseInt(string(m[1]), 10, 64)
	if err != nil {
		return 0, false
	}
	return time.Duration(ns), true
}

// metered approximates Network.framework's "expensive" flag, which needs cgo
// to read: the default route going out through a tethered phone (iPhone USB
// or Bluetooth PAN). What it cannot see without cgo: a Wi-Fi Personal
// Hotspot, which macOS recognises from the access point's vendor element, and
// Low Data Mode ("constrained"). docs/PRD_GAP_AUDIT.md records the gap.
func metered(ctx context.Context) bool {
	out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "default").Output()
	if err != nil {
		return false
	}
	dev := ""
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && k == "interface" {
			dev = strings.TrimSpace(v)
		}
	}
	if dev == "" {
		return false
	}
	ports, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-listallhardwareports").Output()
	if err != nil {
		return false
	}
	return tetheredPort(string(ports), dev)
}

// tetheredPort reads `networksetup -listallhardwareports` and reports whether
// dev is a phone-tethering port.
func tetheredPort(ports, dev string) bool {
	port := ""
	for _, line := range strings.Split(ports, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "Hardware Port:"); ok {
			port = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(line, "Device:"); ok && strings.TrimSpace(v) == dev {
			p := strings.ToLower(port)
			return strings.Contains(p, "iphone") || strings.Contains(p, "bluetooth pan")
		}
	}
	return false
}
