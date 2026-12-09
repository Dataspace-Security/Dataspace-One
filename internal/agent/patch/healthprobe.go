package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/appcontrol"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// The PRD 13 health probes: a process, a local HTTP endpoint, a database.
// Each is a fixed probe (protocol/healthcheck.go); the ticket names what to
// probe, never a command. They are package variables so tests can replace
// the parts that touch the machine.

const probeTimeout = 10 * time.Second

var listProcesses = appcontrol.ListProcesses

// processRunning reports whether a process with this executable file name
// runs (case-insensitive; ".exe" optional on Windows).
func processRunning(name string) (bool, error) {
	procs, err := listProcesses()
	if err != nil {
		return false, err
	}
	want := strings.ToLower(strings.TrimSuffix(strings.ToLower(name), ".exe"))
	for _, p := range procs {
		base := p.Exe
		if i := strings.LastIndexAny(base, `/\`); i >= 0 {
			base = base[i+1:]
		}
		if strings.TrimSuffix(strings.ToLower(base), ".exe") == want && base != "" {
			return true, nil
		}
	}
	return false, nil
}

// httpOK probes a local URL: 2xx or 3xx within the timeout. Redirects are
// not followed (a redirect to elsewhere is not this machine's health), and
// a certificate is not checked: a local service's own certificate rarely
// names localhost.
func httpOK(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig.InsecureSkipVerify = true // #nosec G402 -- a loopback health probe; see the comment above
	c := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("answered %d", resp.StatusCode)
	}
	return nil
}

// dial is replaced in tests.
var dial = func(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: probeTimeout}
	return d.DialContext(ctx, "tcp", addr)
}

// dbConnect checks a database answers in its own protocol, sending no
// credentials.
func dbConnect(ctx context.Context, target string) error {
	kind, addr, err := protocol.ParseDBTarget(target)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	c, err := dial(ctx, addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(probeTimeout))
	return dbHandshake(kind, c)
}

func dbHandshake(kind string, c io.ReadWriter) error {
	switch kind {
	case "postgres":
		// SSLRequest: length 8, code 80877103. A Postgres server answers
		// one byte, 'S' or 'N'.
		if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
			return err
		}
		b := make([]byte, 1)
		if _, err := io.ReadFull(c, b); err != nil {
			return err
		}
		if b[0] != 'S' && b[0] != 'N' {
			return errors.New("not a PostgreSQL answer")
		}
	case "mysql":
		// The server speaks first: a packet header (3-byte length, sequence
		// 0) and protocol version 10, or an error packet (0xff) when it
		// refuses this host -- which is still the server answering.
		h := make([]byte, 5)
		if _, err := io.ReadFull(c, h); err != nil {
			return err
		}
		if h[3] != 0 || (h[4] != 10 && h[4] != 0xff) {
			return errors.New("not a MySQL greeting")
		}
	case "redis":
		if _, err := c.Write([]byte("PING\r\n")); err != nil {
			return err
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return err
		}
		// +PONG, or -NOAUTH when a password is set: either way Redis answered.
		if !strings.HasPrefix(line, "+PONG") && !strings.HasPrefix(line, "-NOAUTH") {
			return fmt.Errorf("unexpected answer %q", strings.TrimSpace(line))
		}
	default:
		return fmt.Errorf("unknown database %q", kind)
	}
	return nil
}
