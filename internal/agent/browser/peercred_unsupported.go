//go:build !windows && !linux && !darwin

package browser

import (
	"errors"
	"net"
)

// peerCredentials is not implemented here. The agent ships for Windows, macOS
// and Linux; on anything else every connection is refused rather than served
// without knowing whose it is.
func peerCredentials(*net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("peer credentials are not implemented on this platform")
}
