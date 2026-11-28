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
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/githook"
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
	// The git pre-push hook's check (internal/agent/githook): a different
	// caller on the same channel, with its own exit status.
	if len(os.Args) > 1 && os.Args[1] == "git-pre-push" {
		os.Exit(runGitPrePush(os.Args[2:]))
	}

	var dataDir string
	var showVersion bool
	flag.StringVar(&dataDir, "data-dir", "",
		"look for the agent's socket only in this data directory (default: the system agent's, then this user's)")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("dssone-browser-host %s (%s)\n", version, commit)
		return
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

// runGitPrePush is `dssone-browser-host git-pre-push <remote> <url>`, run by
// the hook with git's ref lines on standard input. 0 lets the push go, 1
// refuses it; everything that is not the agent refusing is 0.
func runGitPrePush(args []string) (code int) {
	defer func() {
		if recover() != nil {
			code = 0
		}
	}()
	var remoteName, remoteURL string
	if len(args) > 0 {
		remoteName = args[0]
	}
	if len(args) > 1 {
		remoteURL = args[1]
	}
	// No data directory: dial searches the system agent's socket and then
	// this user's own, the same as the browser path. A system agent's data
	// directory is one this user cannot enter.
	return githook.PrePush(remoteName, remoteURL, os.Stdin, os.Stderr, githook.SystemGit,
		func(req browser.Request) (browser.Response, error) { return ask("", req) },
		pushReason)
}

// pushReason is the business reason for a push: DSSONE_PUSH_REASON, or typed
// at the terminal when there is one. Standard input is git's ref list, so
// the terminal is opened directly.
func pushReason(prompt string) string {
	if r := strings.TrimSpace(os.Getenv(githook.ReasonEnv)); r != "" {
		return r
	}
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONIN$"
	}
	tty, err := os.Open(name)
	if err != nil {
		return ""
	}
	defer tty.Close()
	fmt.Fprint(os.Stderr, prompt)
	line, _ := bufio.NewReader(tty).ReadString('\n')
	return strings.TrimSpace(line)
}

// dial connects to the first agent that answers.
//
// The system agent's socket first, then this user's own install: the same
// precedence config.DefaultDataDir gives the two. Without -data-dir this no
// longer derives the socket from the data directory at all, because a system
// agent's data directory is one the signed-in user cannot enter -- which is
// why, before, the extension on a system-installed machine reached nothing.
// browser.Dial refuses a socket served by anyone but root or this user.
func dial(dataDir string) (net.Conn, error) {
	endpoints := browser.HostEndpoints(dataDir)
	if len(endpoints) == 0 {
		return nil, fmt.Errorf("no browser channel on this platform")
	}
	var errs []error
	for _, endpoint := range endpoints {
		conn, err := browser.Dial(endpoint, dialTimeout)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}
