package remote_test

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	agentremote "github.com/dataspace-security/dssone/internal/agent/remote"
)

// The peer checks, through fakes of the OS, so every refusal path runs on any
// OS: logind on Linux, the pipe client's session on Windows.

type fakeLogind struct {
	seatErr  error
	active   string
	props    map[string]string
	propsErr error
}

func (f fakeLogind) SeatActiveSession(seat string) (string, error) {
	if seat != "seat0" {
		return "", errors.New("asked about " + seat)
	}
	return f.active, f.seatErr
}

func (f fakeLogind) SessionProperties(id string) (map[string]string, error) {
	if id != f.active {
		return nil, errors.New("no such session " + id)
	}
	return f.props, f.propsErr
}

// ashaAtX11 is session 2: asha (uid 1000) signed in to an X11 session at
// the console.
func ashaAtX11() map[string]string {
	return map[string]string{"Name": "asha", "User": "1000", "Type": "x11", "Class": "user",
		"State": "active", "Active": "yes", "Remote": "no"}
}

func peerUID(uid uint32, user string) func(net.Conn) (uint32, string, bool) {
	return func(net.Conn) (uint32, string, bool) { return uid, user, true }
}

func TestLinuxPeerCheckIsDefaultDeny(t *testing.T) {
	with := func(change func(map[string]string)) map[string]string {
		p := ashaAtX11()
		change(p)
		return p
	}
	cases := []struct {
		name   string
		logind agentremote.Logind
		peer   func(net.Conn) (uint32, string, bool)
		want   error
		user   string
	}{
		{name: "logind unavailable", logind: fakeLogind{seatErr: errors.New("dbus: connection refused")},
			peer: peerUID(1000, "asha"), want: agentremote.ErrSessionSourceUnavailable},
		{name: "no logind at all", logind: nil, peer: peerUID(1000, "asha"), want: agentremote.ErrSessionSourceUnavailable},
		{name: "session properties unreadable", logind: fakeLogind{active: "2", propsErr: errors.New("timeout")},
			peer: peerUID(1000, "asha"), want: agentremote.ErrSessionSourceUnavailable},
		{name: "no active session on seat0", logind: fakeLogind{active: ""},
			peer: peerUID(1000, "asha"), want: agentremote.ErrNoActiveSession},
		{name: "login screen (greeter)", logind: fakeLogind{active: "c1", props: with(func(p map[string]string) {
			p["Class"], p["Name"], p["User"] = "greeter", "gdm", "120"
		})}, peer: peerUID(120, "gdm"), want: agentremote.ErrNoActiveSession},
		{name: "text console", logind: fakeLogind{active: "2", props: with(func(p map[string]string) { p["Type"] = "tty" })},
			peer: peerUID(1000, "asha"), want: agentremote.ErrNoActiveSession},
		{name: "remote session", logind: fakeLogind{active: "2", props: with(func(p map[string]string) { p["Remote"] = "yes" })},
			peer: peerUID(1000, "asha"), want: agentremote.ErrNoActiveSession},
		{name: "session not active", logind: fakeLogind{active: "2", props: with(func(p map[string]string) {
			p["Active"], p["State"] = "no", "online"
		})}, peer: peerUID(1000, "asha"), want: agentremote.ErrNoActiveSession},
		{name: "active session user mismatch", logind: fakeLogind{active: "2", props: ashaAtX11()},
			peer: peerUID(1001, "eve"), want: agentremote.ErrPeerMismatch},
		{name: "root's helper is not asha's", logind: fakeLogind{active: "2", props: ashaAtX11()},
			peer: peerUID(0, "root"), want: agentremote.ErrPeerMismatch},
		{name: "peer not identified", logind: fakeLogind{active: "2", props: ashaAtX11()},
			peer: func(net.Conn) (uint32, string, bool) { return 0, "", false }, want: agentremote.ErrPeerUnknown},
		{name: "match", logind: fakeLogind{active: "2", props: ashaAtX11()}, peer: peerUID(1000, "asha"), user: "asha"},
		{name: "match on wayland", logind: fakeLogind{active: "3", props: with(func(p map[string]string) { p["Type"] = "wayland" })},
			peer: peerUID(1000, "asha"), user: "asha"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := agentremote.LogindSessions{Logind: c.logind, PeerUID: c.peer}
			user, err := agentremote.VerifyPeer(s, nil)
			if c.want != nil {
				if !errors.Is(err, c.want) {
					t.Fatalf("err = %v, want %v", err, c.want)
				}
				if user != "" {
					t.Fatalf("refused, yet attributed to %q", user)
				}
				return
			}
			if err != nil {
				t.Fatalf("refused the person at the screen: %v", err)
			}
			if user != c.user {
				t.Fatalf("user = %q, want %q", user, c.user)
			}
		})
	}
}

type fakeWindows struct {
	console  uint32
	pid      uint32
	pidErr   error
	sessions map[uint32]uint32
	users    map[uint32]string
}

func (f fakeWindows) PipeClientPID(net.Conn) (uint32, error) { return f.pid, f.pidErr }
func (f fakeWindows) ProcessSessionID(pid uint32) (uint32, error) {
	s, ok := f.sessions[pid]
	if !ok {
		return 0, errors.New("no such process")
	}
	return s, nil
}
func (f fakeWindows) ActiveConsoleSessionID() uint32 { return f.console }
func (f fakeWindows) ProcessUser(pid uint32) (string, error) {
	return f.users[pid], nil
}

func TestWindowsPeerCheckIsTheOSReportedSession(t *testing.T) {
	procs := map[uint32]uint32{4120: 2, 5300: 3, 600: 0}
	users := map[uint32]string{4120: `BANK\asha`, 5300: `BANK\eve`, 600: `NT AUTHORITY\SYSTEM`}
	cases := []struct {
		name string
		api  fakeWindows
		want error
		user string
	}{
		{name: "mismatched session", api: fakeWindows{console: 2, pid: 5300}, want: agentremote.ErrPeerMismatch},
		{name: "a service in session 0", api: fakeWindows{console: 2, pid: 600}, want: agentremote.ErrPeerMismatch},
		{name: "no console session", api: fakeWindows{console: agentremote.NoConsoleSession, pid: 4120},
			want: agentremote.ErrNoActiveSession},
		{name: "console is session 0", api: fakeWindows{console: 0, pid: 600}, want: agentremote.ErrNoActiveSession},
		{name: "pipe client unknown", api: fakeWindows{console: 2, pidErr: errors.New("not a pipe")},
			want: agentremote.ErrPeerUnknown},
		{name: "process gone", api: fakeWindows{console: 2, pid: 9999}, want: agentremote.ErrPeerUnknown},
		{name: "match", api: fakeWindows{console: 2, pid: 4120}, user: `BANK\asha`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.api.sessions, c.api.users = procs, users
			user, err := agentremote.VerifyPeer(agentremote.WindowsSessions{API: c.api}, nil)
			if c.want != nil {
				if !errors.Is(err, c.want) {
					t.Fatalf("err = %v, want %v", err, c.want)
				}
				return
			}
			if err != nil || user != c.user {
				t.Fatalf("user = %q err = %v, want %q", user, err, c.user)
			}
		})
	}
	if _, err := agentremote.VerifyPeer(agentremote.WindowsSessions{}, nil); !errors.Is(err, agentremote.ErrSessionSourceUnavailable) {
		t.Fatalf("no API: %v", err)
	}
}

// The real logind reader against a stand-in loginctl: the output it parses
// and the session id it refuses to pass on.
func TestLoginctlReadsLogind(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for loginctl")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "loginctl")
	body := `#!/bin/sh
case "$2" in
show-seat) echo "ActiveSession=2" ;;
show-session) printf 'Name=asha\nUser=1000\nType=x11\nClass=user\nState=active\nActive=yes\nRemote=no\n' ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	s := agentremote.LogindSessions{Logind: agentremote.Loginctl{Path: script}, PeerUID: peerUID(1000, "asha")}
	if user, err := agentremote.VerifyPeer(s, nil); err != nil || user != "asha" {
		t.Fatalf("user = %q err = %v", user, err)
	}
	if _, err := (agentremote.Loginctl{Path: script}).SessionProperties("--help"); err == nil {
		t.Fatal("an option-like session id was passed to loginctl")
	}
	missing := agentremote.LogindSessions{Logind: agentremote.Loginctl{Path: filepath.Join(dir, "absent")},
		PeerUID: peerUID(1000, "asha")}
	if _, err := agentremote.VerifyPeer(missing, nil); !errors.Is(err, agentremote.ErrSessionSourceUnavailable) {
		t.Fatalf("loginctl missing: %v", err)
	}
}
