//go:build !windows

package browser

import (
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// --- Where the socket goes -------------------------------------------------

func TestASystemAgentServesFromTheRuntimeDirectory(t *testing.T) {
	p := planFor("/var/lib/dataspace-dlp", "/var/lib/dataspace-dlp", "/run/dssone", 0)
	if p.path != "/run/dssone/browser.sock" || p.runtimeDir != "/run/dssone" {
		t.Fatalf("system agent plan = %+v; want the socket in /run/dssone, not the root-only state directory", p)
	}
	if p.sockMode != 0o666 || !p.shared {
		t.Fatalf("system agent plan = %+v; every signed-in user's host must be able to connect", p)
	}
	// A trailing slash is still the system directory.
	if q := planFor("/var/lib/dataspace-dlp/", "/var/lib/dataspace-dlp", "/run/dssone", 0); q.path != p.path {
		t.Fatalf("trailing slash changed the plan: %+v", q)
	}
}

func TestAPerUserAgentKeepsItsSocketToItsUser(t *testing.T) {
	p := planFor("/home/a/.config/dataspace-dlp", "/var/lib/dataspace-dlp", "/run/dssone", 1000)
	if p.path != "/home/a/.config/dataspace-dlp/browser.sock" || p.runtimeDir != "" {
		t.Fatalf("per-user plan = %+v; want the socket in the user's own data directory", p)
	}
	if p.sockMode != 0o600 || p.shared {
		t.Fatalf("per-user plan = %+v; want 0600 and only this user accepted", p)
	}
	// Not root, so it cannot create /run/dssone even pointed at the system
	// directory; it serves from where it was told and only to itself.
	if q := planFor("/var/lib/dataspace-dlp", "/var/lib/dataspace-dlp", "/run/dssone", 1000); q.runtimeDir != "" || q.shared {
		t.Fatalf("a non-root agent was planned into the system runtime directory: %+v", q)
	}
}

func TestRootWithItsOwnDataDirectoryServesFromIt(t *testing.T) {
	p := planFor("/srv/dlp", "/var/lib/dataspace-dlp", "/run/dssone", 0)
	if p.path != "/srv/dlp/browser.sock" || p.runtimeDir != "" || !p.shared {
		t.Fatalf("plan = %+v", p)
	}
}

func TestTheHostTriesTheSystemSocketFirst(t *testing.T) {
	got := hostEndpoints("", "/run/dssone/browser.sock", "/home/a/.config/dataspace-dlp", "/var/lib/dataspace-dlp")
	want := []string{
		"/run/dssone/browser.sock",
		"/home/a/.config/dataspace-dlp/browser.sock",
		"/var/lib/dataspace-dlp/browser.sock",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("endpoints = %v, want %v", got, want)
	}
	// No profile directory: skipped, not an empty path.
	got = hostEndpoints("", "/run/dssone/browser.sock", "", "/var/lib/dataspace-dlp")
	if len(got) != 2 || got[1] != "/var/lib/dataspace-dlp/browser.sock" {
		t.Fatalf("endpoints without a profile = %v", got)
	}
}

func TestAnExplicitDataDirectoryIsTheOnlyPlaceTheHostLooks(t *testing.T) {
	got := hostEndpoints("/tmp/dlp1", "/run/dssone/browser.sock", "/home/a/.config/dataspace-dlp", "/var/lib/dataspace-dlp")
	if len(got) != 1 || got[0] != "/tmp/dlp1/browser.sock" {
		t.Fatalf("endpoints = %v; -data-dir must override the search", got)
	}
}

// --- Creating the runtime directory safely --------------------------------

func TestTheRuntimeDirectoryIsCreatedRootOwnedAnd0755(t *testing.T) {
	dir := filepath.Join(shortTemp(t), "run")
	if err := secureRuntimeDir(dir, os.Geteuid()); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %v, want a 0755 directory", fi.Mode())
	}
	// Idempotent: the second start of the agent finds it and accepts it.
	if err := secureRuntimeDir(dir, os.Geteuid()); err != nil {
		t.Fatalf("an existing directory of ours was refused: %v", err)
	}
}

func TestAnExistingRuntimeDirectoryOfOursHasItsModeCorrected(t *testing.T) {
	dir := filepath.Join(shortTemp(t), "run")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := secureRuntimeDir(dir, os.Geteuid()); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(dir)
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode = %v; a world-writable runtime directory would let anyone replace the socket", fi.Mode().Perm())
	}
}

func TestASymlinkAtTheRuntimeDirectoryIsRefused(t *testing.T) {
	base := shortTemp(t)
	target := filepath.Join(base, "attacker")
	if err := os.Mkdir(target, 0o777); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "run")
	if err := os.Symlink(target, dir); err != nil {
		t.Fatal(err)
	}
	if err := secureRuntimeDir(dir, os.Geteuid()); err == nil {
		t.Fatal("a symlink planted at the runtime directory was accepted and would be followed")
	}
}

func TestAFileAtTheRuntimeDirectoryIsRefused(t *testing.T) {
	dir := filepath.Join(shortTemp(t), "run")
	if err := os.WriteFile(dir, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := secureRuntimeDir(dir, os.Geteuid()); err == nil {
		t.Fatal("a plain file at the runtime directory path was accepted")
	}
}

// Somebody else created the directory before the agent first ran. Simulated
// by claiming to be a different account: the directory is then not "ours".
// shortTemp's own directory is used, so that the parent is /tmp -- root's,
// and sticky -- and the refusal is about the directory, not its parent.
func TestARuntimeDirectoryOwnedBySomeoneElseIsRefused(t *testing.T) {
	dir := shortTemp(t)
	err := secureRuntimeDir(dir, os.Geteuid()+1)
	if err == nil {
		t.Fatal("a runtime directory owned by another account was accepted")
	}
	if !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("error does not say why: %v", err)
	}
}

func TestAWorldWritableParentWithoutStickyIsRefused(t *testing.T) {
	parent := filepath.Join(shortTemp(t), "open")
	if err := os.Mkdir(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := secureRuntimeDir(filepath.Join(parent, "run"), os.Geteuid()); err == nil {
		t.Fatal("a runtime directory under a world-writable, non-sticky parent was accepted; " +
			"anyone could rename it away and put their own in its place")
	}
	// The sticky bit is what makes /tmp safe for this, and it is accepted.
	if err := os.Chmod(parent, 0o777|fs.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := secureRuntimeDir(filepath.Join(parent, "run"), os.Geteuid()); err != nil {
		t.Fatalf("a sticky world-writable parent was refused: %v", err)
	}
}

// --- Clearing what an earlier agent left -----------------------------------

func TestAStaleSocketIsCleared(t *testing.T) {
	path := filepath.Join(shortTemp(t), "browser.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close() // a killed agent: the file stays, nothing answers
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("setup: the stale socket is not there: %v", err)
	}
	if err := clearStale(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stale socket survived: %v", err)
	}
}

func TestALiveSocketIsNotCleared(t *testing.T) {
	path := filepath.Join(shortTemp(t), "browser.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	if err := clearStale(path); err == nil {
		t.Fatal("a socket a running agent is serving was cleared")
	}
}

// A symlink at the socket path is removed, not followed: neither dialled (so
// it cannot make another process's socket look like ours) nor unlinked
// through (so its target survives).
func TestASymlinkAtTheSocketPathIsRemovedNotFollowed(t *testing.T) {
	base := shortTemp(t)
	target := filepath.Join(base, "precious")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "browser.sock")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := clearStale(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the symlink is still there")
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("the symlink's target was removed: %v", err)
	}
}

// --- Identifying who connected ---------------------------------------------

// A system-mode listener in a temporary runtime directory, a connection from
// this (non-root, ordinarily) process, and the uid and account the kernel
// reports for it.
func TestAConnectionIsAcceptedAndItsUIDRecorded(t *testing.T) {
	ln := systemListener(t)
	defer ln.Close()

	type accepted struct {
		peer Peer
		ok   bool
		err  error
	}
	got := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- accepted{err: err}
			return
		}
		defer c.Close()
		p, ok := PeerOf(c)
		got <- accepted{peer: p, ok: ok}
	}()

	conn, err := Dial(ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	a := <-got
	if a.err != nil {
		t.Fatal(a.err)
	}
	if !a.ok {
		t.Fatal("an accepted connection carries no peer")
	}
	if a.peer.UID != uint32(os.Getuid()) {
		t.Errorf("uid = %d, want %d", a.peer.UID, os.Getuid())
	}
	if a.peer.PID != 0 && a.peer.PID != int32(os.Getpid()) {
		t.Errorf("pid = %d, want %d", a.peer.PID, os.Getpid())
	}
	if me, err := user.Current(); err == nil && a.peer.User != me.Username {
		t.Errorf("user = %q, want %q", a.peer.User, me.Username)
	}
}

// A per-user agent closes a connection from another account without serving
// it. Simulated by telling the listener it belongs to a different uid.
func TestAPerUserAgentRefusesAnotherUsersConnection(t *testing.T) {
	path := filepath.Join(shortTemp(t), "browser.sock")
	l, err := listen(listenPlan{path: path, sockMode: 0o600})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	al := l.(*authListener)
	al.owner = uint32(os.Geteuid()) + 1
	al.log = slog.New(slog.DiscardHandler)

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
		}
	}()

	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("another user's connection was served")
	}
	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("Accept handed another user's connection to the server")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestAPerUserSocketIsTheUsersAlone(t *testing.T) {
	path := filepath.Join(shortTemp(t), "browser.sock")
	l, err := listen(listenPlan{path: path, sockMode: 0o600})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("per-user socket mode = %v, want 0600", fi.Mode().Perm())
	}
}

func TestTheSystemSocketIsOpenToEveryUser(t *testing.T) {
	ln := systemListener(t)
	defer ln.Close()
	fi, err := os.Stat(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o666 {
		t.Fatalf("system socket mode = %v, want 0666: the browser host runs as each signed-in user", fi.Mode().Perm())
	}
	dir, _ := os.Lstat(filepath.Dir(ln.Addr().String()))
	if dir.Mode().Perm() != 0o755 {
		t.Fatalf("runtime directory mode = %v, want 0755", dir.Mode().Perm())
	}
}

// --- Attribution end to end ------------------------------------------------

// Through Serve: the event is attributed to the account the kernel named,
// whatever the extension says.
func TestABrowserEventIsAttributedToTheConnectingUser(t *testing.T) {
	ln := systemListener(t)
	d := &recordingDecider{result: Result{Verdict: policy.Block, Applied: true}}
	s := New(Options{Decider: d, Log: slog.New(slog.DiscardHandler)})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(ctx, ln) }()
	defer func() { cancel(); <-done }()

	conn, err := Dial(ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := WriteMessage(conn, Request{
		ID: 7, Kind: KindUpload, PageURL: "https://mail.personal.example/",
		FileName: "customers.csv", Content: base64.StdEncoding.EncodeToString([]byte("aadhaar")),
		Browser: "chrome",
	}); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := ReadMessage(conn, &resp); err != nil {
		t.Fatal(err)
	}

	obs := d.last()
	want := userName(uint32(os.Getuid()))
	if obs.Actor.User != want {
		t.Fatalf("event attributed to %q, want the connecting account %q", obs.Actor.User, want)
	}
}

// Two users' extensions both number their requests from 1. One user's answer
// must not resolve, or learn the outcome of, the other's prompt.
func TestOneUsersAnswerCannotResolveAnothersPrompt(t *testing.T) {
	d := &recordingDecider{result: Result{Verdict: policy.Justify, Applied: true}}
	s := New(Options{Decider: d, Log: slog.New(slog.DiscardHandler)})

	alice := withPeer(context.Background(), Peer{UID: 1001, User: "alice"})
	bob := withPeer(context.Background(), Peer{UID: 1002, User: "bob"})
	upload := Request{
		ID: 1, Kind: KindUpload, PageURL: "https://mail.personal.example/",
		FileName: "a.csv", Content: base64.StdEncoding.EncodeToString([]byte("x")),
	}

	if r := s.Handle(alice, upload); r.Reason != ReasonJustify {
		t.Fatalf("alice's upload: reason %q, want justify", r.Reason)
	}
	if r := s.Handle(bob, Request{ID: 1, Justification: "because"}); r.Allow || r.Reason == ReasonJustified {
		t.Fatalf("bob resolved alice's prompt: %+v", r)
	}
	if r := s.Handle(alice, Request{ID: 1, Justification: "ticket 42"}); r.Reason != ReasonJustified {
		t.Fatalf("alice's own answer was not accepted after bob's attempt: %+v", r)
	}
	if got := d.last(); got.Actor.User != "alice" || got.Justification != "ticket 42" {
		t.Fatalf("recorded %q / %q, want alice's prompt with her reason", got.Actor.User, got.Justification)
	}
}

// --- Helpers ----------------------------------------------------------------

func systemListener(t *testing.T) net.Listener {
	t.Helper()
	dir := filepath.Join(shortTemp(t), "run")
	l, err := listen(listenPlan{
		path: filepath.Join(dir, socketName), runtimeDir: dir, sockMode: 0o666, shared: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func shortTemp(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "dlp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

type recordingDecider struct {
	mu     sync.Mutex
	result Result
	obs    []collector.Observation
}

func (d *recordingDecider) Evaluate(_ context.Context, obs collector.Observation) (Result, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.obs = append(d.obs, obs)
	return d.result, nil
}

func (d *recordingDecider) last() collector.Observation {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.obs) == 0 {
		return collector.Observation{}
	}
	return d.obs[len(d.obs)-1]
}
