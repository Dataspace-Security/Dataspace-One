//go:build windows

package browser

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
)

// namedPipe is the pipe for a named channel.
func namedPipe(name string) string {
	return `\\.\pipe\dataspace-dlp-` + strings.TrimSuffix(name, ".sock")
}

// ListenNamed opens another local channel beside the browser channel, with
// the browser pipe's DACL: SYSTEM, administrators, and authenticated users,
// who are the helper processes running in each person's session. Created with
// FILE_CREATE semantics, so a pipe somebody else squatted on fails to open.
//
// Not verified on Windows: compiles and vets, never executed.
func ListenNamed(_ string, name string) (net.Listener, error) {
	pipe := namedPipe(name)
	ln, err := winio.ListenPipe(pipe, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
		InputBufferSize:    MaxMessageBytes,
		OutputBufferSize:   MaxMessageBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("browser: listen on %s: %w", pipe, err)
	}
	return ln, nil
}

// NamedEndpoints is the one pipe.
func NamedEndpoints(_ string, name string) []string { return []string{namedPipe(name)} }

// DialEndpoint connects to a named channel's pipe.
func DialEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	return winio.DialPipe(endpoint, &timeout)
}
