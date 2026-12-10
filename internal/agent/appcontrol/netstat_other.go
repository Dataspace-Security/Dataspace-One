//go:build !linux

package appcontrol

import (
	"context"
	"os/exec"
	"runtime"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// ReadNetwork runs netstat (Windows and macOS ship it).
func ReadNetwork() ([]protocol.Listener, []protocol.Connection, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := []string{"-an", "-p", "tcp"}
	if runtime.GOOS == "windows" {
		args = []string{"-ano", "-p", "tcp"}
	}
	out, err := exec.CommandContext(ctx, "netstat", args...).Output()
	if err != nil {
		return nil, nil, false
	}
	rows := ParseNetstat(string(out))
	if runtime.GOOS == "windows" {
		// IPv6 is a separate protocol name on Windows.
		if out6, err := exec.CommandContext(ctx, "netstat", "-ano", "-p", "tcpv6").Output(); err == nil {
			rows = append(rows, ParseNetstat(string(out6))...)
		}
	}
	l, c := summarise(rows)
	return l, c, true
}
