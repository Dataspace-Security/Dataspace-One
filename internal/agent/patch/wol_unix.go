//go:build !windows

package agent

import (
	"net"
	"syscall"
)

// enableBroadcast sets SO_BROADCAST, without which the kernel refuses a
// datagram to a broadcast address.
func enableBroadcast(c *net.UDPConn) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1) // #nosec G115 -- a socket fd
	}); err != nil {
		return err
	}
	return serr
}
