// Command dssone-browser-host relays between a browser extension and the agent.
//
// The browser spawns this process and talks to it over stdin and stdout using
// Chrome's native-messaging framing. It forwards each message to the agent and
// writes the answer back. That is all it does, and the fact that it does no
// more is the point -- see the package comment on internal/agent/browser for why
// the decision cannot happen in this process.
//
// # Failure is an allow
//
// Every error path here writes an allow and keeps going. This process sits
// between a user and the upload button they just pressed: if the agent is
// restarting, or the socket is missing because DLP was uninstalled, the correct
// outcome is the browser working normally. A relay that failed closed would
// turn an agent restart into a bank whose staff cannot attach anything to
// anything, which is the ADR-0004 failure mode applied to a channel nobody
// would accept it on.
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/config"
)

// Stamped at link time by scripts/build-release.sh.
var (
	version = "0.0.0-dev"
	commit  = "unknown"
)

// dialTimeout and callTimeout bound one exchange with the agent.
//
// Both are comfortably inside browser.Budget plus a margin, so that when the
// agent is slow it is the agent's own budget that expires and produces a
// recorded decision, rather than this process guessing.
const (
	dialTimeout = 2 * time.Second
	callTimeout = 6 * time.Second
)

func main() {
	var dataDir string
	var showVersion bool
	flag.StringVar(&dataDir, "data-dir", "", "agent data directory (defaults to the installed location)")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("dssone-browser-host %s (%s)\n", version, commit)
		return
	}
	if dataDir == "" {
		dataDir = config.DefaultDataDir()
	}

	// Nothing is written to stdout except protocol frames: the browser parses
	// that stream, and a stray line of logging desynchronises it. Diagnostics go
	// to stderr, which the browser captures for its own log.
	run(os.Stdin, os.Stdout, dataDir)
}

func run(in io.Reader, out io.Writer, dataDir string) {
	for {
		var req browser.Request
		if err := browser.ReadMessage(in, &req); err != nil {
			// Closed stdin is the browser shutting us down, which is ordinary.
			if err != browser.ErrClosed {
				fmt.Fprintf(os.Stderr, "dssone-browser-host: %v\n", err)
			}
			return
		}

		resp, err := ask(dataDir, req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "dssone-browser-host: agent unreachable: %v\n", err)
			resp = browser.Response{
				ID: req.ID, Allow: true, Reason: browser.ReasonUnavailable,
			}
		}

		if err := browser.WriteMessage(out, resp); err != nil {
			fmt.Fprintf(os.Stderr, "dssone-browser-host: %v\n", err)
			return
		}
	}
}

// ask forwards one request to the agent.
//
// A fresh connection per message rather than one held open. The agent is a
// service that restarts on upgrade and this process lives as long as the
// browser does -- a held connection would be a socket that silently died during
// an agent update and started failing every upload afterwards. Reconnecting
// costs a local socket handshake and makes an agent that has gone away visible
// immediately.
func ask(dataDir string, req browser.Request) (browser.Response, error) {
	conn, err := dial(dataDir)
	if err != nil {
		return browser.Response{}, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(callTimeout))

	if err := browser.WriteMessage(conn, req); err != nil {
		return browser.Response{}, err
	}
	var resp browser.Response
	if err := browser.ReadMessage(conn, &resp); err != nil {
		return browser.Response{}, err
	}

	// The agent echoes the id. A mismatch means the stream is out of step with
	// itself, and answering a question with somebody else's answer is worse
	// than not answering: it could deny an upload the policy permitted.
	if resp.ID != req.ID {
		return browser.Response{}, fmt.Errorf("agent answered id %d for request %d", resp.ID, req.ID)
	}
	return resp, nil
}

func dial(dataDir string) (net.Conn, error) {
	endpoint := browser.EndpointFor(dataDir)
	if endpoint == "" {
		return nil, fmt.Errorf("no browser channel on this platform")
	}
	return browser.Dial(endpoint, dialTimeout)
}
