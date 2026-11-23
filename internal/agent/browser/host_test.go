package browser_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/browser"
)

// End to end through the real relay binary: extension framing in on one side,
// agent decision out the other. The pieces are tested separately above; this is
// the test that says they were built against the same understanding.
//
// Skipped on Windows, where the transport is a named pipe the test cannot
// create and the binary would not find a socket to dial.
func TestTheHostRelaysAVerdictEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Windows transport is a named pipe; see listener_windows.go")
	}

	dataDir := shortTempDir(t)

	ln, err := browser.Listen(dataDir)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	s := newServer(blockingDecider())
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-served:
		case <-time.After(10 * time.Second):
			t.Error("Serve did not stop within 10s of cancellation")
		}
	})

	host := buildHost(t)

	// One request in, framed exactly as Chrome would frame it.
	var stdin bytes.Buffer
	if err := browser.WriteMessage(&stdin, browser.Request{
		ID: 42, Kind: browser.KindUpload,
		PageURL:  "https://mail.personal.example/compose",
		FileName: "customers.csv", FileSize: 9,
		Content: base64.StdEncoding.EncodeToString([]byte("aadhaar12")),
		Browser: "chrome", ExtensionVersion: "1.0.0",
	}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.Command(host, "-data-dir", dataDir)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = &stdin, &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("host exited with %v\nstderr: %s", err, stderr.String())
	}

	var resp browser.Response
	if err := browser.ReadMessage(&stdout, &resp); err != nil {
		t.Fatalf("read the host's answer: %v\nstderr: %s", err, stderr.String())
	}
	if resp.ID != 42 {
		t.Errorf("id = %d, want 42", resp.ID)
	}
	if resp.Allow {
		t.Fatal("an applied block came back through the host as an allow")
	}
	if resp.Reason != browser.ReasonPolicyDeny {
		t.Errorf("reason = %q, want policy_deny", resp.Reason)
	}
}

// With no agent listening, the relay must allow. This is the agent-upgrade case
// and the DLP-uninstalled case, and failing closed in either one would be a
// browser that cannot attach anything until somebody notices.
func TestTheHostAllowsWhenTheAgentIsAbsent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the Windows transport is a named pipe; see listener_windows.go")
	}

	// A directory with no socket in it: nothing is listening.
	dataDir := t.TempDir()
	host := buildHost(t)

	var stdin bytes.Buffer
	if err := browser.WriteMessage(&stdin, browser.Request{
		ID: 7, Kind: browser.KindUpload, FileName: "customers.csv",
		Content: base64.StdEncoding.EncodeToString([]byte("aadhaar12")),
	}); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.Command(host, "-data-dir", dataDir)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = &stdin, &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("host exited with %v\nstderr: %s", err, stderr.String())
	}

	var resp browser.Response
	if err := browser.ReadMessage(&stdout, &resp); err != nil {
		t.Fatalf("the host answered nothing with no agent present: %v\nstderr: %s",
			err, stderr.String())
	}
	if !resp.Allow {
		t.Fatal("the host denied an upload because the agent was not running")
	}
	if resp.Reason != browser.ReasonUnavailable {
		t.Errorf("reason = %q, want unavailable", resp.Reason)
	}
}

// A data-directory socket is open to every user only when root serves it. A
// per-user agent's is its user's alone: that agent accepts nobody else. The
// system agent's socket, in its runtime directory, is 0666 so every signed-in
// user's host can reach it; see listener_unix_test.go.
func TestADataDirectorySocketIsOpenOnlyWhenRootServesIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses a named pipe DACL; see listener_windows.go")
	}

	dataDir := shortTempDir(t)
	ln, err := browser.Listen(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	info, err := os.Stat(browser.EndpointFor(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	want := os.FileMode(0o600)
	if os.Geteuid() == 0 {
		want = 0o666
	}
	if info.Mode().Perm() != want {
		t.Fatalf("socket mode is %v, want %v", info.Mode().Perm(), want)
	}
}

// A second agent must not silently take over a channel the first one is serving.
func TestListenRefusesWhenTheChannelIsAlreadyServed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses ListenPipe's FILE_CREATE disposition; see listener_windows.go")
	}

	dataDir := shortTempDir(t)
	first, err := browser.Listen(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	// Prove the first listener is genuinely serving before claiming the second
	// should be refused -- otherwise this passes against a dead socket.
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := first.Accept()
		if err == nil {
			conn.Close()
		}
	}()
	probe, err := browser.Dial(browser.EndpointFor(dataDir), 2*time.Second)
	if err != nil {
		t.Fatalf("the first listener is not accepting: %v", err)
	}
	probe.Close()
	<-done

	second, err := browser.Listen(dataDir)
	if err == nil {
		second.Close()
		t.Fatal("a second Listen succeeded while the first was serving; one of two " +
			"agents would answer the browser and the other would be ignored")
	}
}

// buildHost compiles the relay once per test binary.
func buildHost(t *testing.T) string {
	t.Helper()
	hostOnce.Do(func() {
		// Not t.TempDir: the binary is shared by every test in this file and
		// would be deleted when whichever test built it first finished.
		dir, err := os.MkdirTemp("", "dssone-host-build")
		if err != nil {
			hostErr = err
			return
		}
		hostDir = dir
		// Named so that a leftover binary is obviously a test artefact.
		hostPath = filepath.Join(dir, "dssone-browser-host-test")
		out, err := exec.Command("go", "build", "-o", hostPath,
			"github.com/dataspace-security/dssone/cmd/dssone-browser-host").CombinedOutput()
		if err != nil {
			hostErr = err
			t.Fatalf("build the host: %v\n%s", err, out)
		}
	})
	if hostErr != nil {
		t.Fatalf("build the host: %v", hostErr)
	}
	return hostPath
}

var (
	hostOnce sync.Once
	hostPath string
	hostDir  string
	hostErr  error
)

// TestMain removes the shared host binary once every test that uses it is done.
func TestMain(m *testing.M) {
	code := m.Run()
	if hostDir != "" {
		_ = os.RemoveAll(hostDir)
	}
	os.Exit(code)
}

// shortTempDir returns a temp directory with a short path.
//
// t.TempDir() on macOS lands under /var/folders/<hash>/... which, plus the
// socket name, exceeds the kernel's 104-byte sockaddr_un limit. That limit is
// real in production too and Listen reports it clearly; here it would just stop
// these tests from running at all.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "dlp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
