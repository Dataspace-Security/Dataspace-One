//go:build windows

package agent

import (
	"net"
	"syscall"
)

// enableBroadcast sets SO_BROADCAST, without which Windows refuses a
// datagram to a broadcast address.
func enableBroadcast(c *net.UDPConn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	}); err != nil {
		return err
	}
	return serr
}
