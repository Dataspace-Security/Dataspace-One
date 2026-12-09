package agentpush

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/ssh"
)

type fakeSSH struct {
	addr      string
	port      int
	key       ssh.PublicKey
	authTries atomic.Int32
	mu        sync.Mutex
	command   string
	stdin     string
}

func startSSH(t *testing.T) *fakeSSH {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSSH{key: signer.PublicKey()}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		f.authTries.Add(1)
		if c.User() == "admin" && string(pw) == "s3cret" {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.addr = "127.0.0.1"
	f.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(nc, cfg)
		}
	}()
	return f
}

func (f *fakeSSH) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			for req := range creqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				n := binary.BigEndian.Uint32(req.Payload[:4])
				cmd := string(req.Payload[4 : 4+n])
				req.Reply(true, nil)
				in, _ := io.ReadAll(ch)
				f.mu.Lock()
				f.command, f.stdin = cmd, string(in)
				f.mu.Unlock()
				io.WriteString(ch, "agent installed and running\n")
				ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
				ch.Close()
			}
		}()
	}
}

func TestPushChecksTheHostKeyBeforeAnyCredential(t *testing.T) {
	if CheckAddress(net.ParseIP("127.0.0.1")) == nil || CheckAddress(net.ParseIP("169.254.169.254")) == nil {
		t.Fatal("loopback or the metadata address is allowed")
	}
	if CheckAddress(net.ParseIP("10.1.2.3")) != nil {
		t.Fatal("a private LAN address is refused")
	}
	old := CheckAddress
	CheckAddress = func(net.IP) error { return nil }
	t.Cleanup(func() { CheckAddress = old })

	f := startSSH(t)
	ctx := context.Background()
	fp, kt, err := Probe(ctx, f.addr, f.port)
	if err != nil || fp != Fingerprint(f.key) || kt != "ssh-ed25519" {
		t.Fatalf("probe = %q %q %v", fp, kt, err)
	}
	if f.authTries.Load() != 0 {
		t.Fatal("the probe offered a credential")
	}

	tgt := Target{Host: f.addr, Port: f.port, User: "admin", Password: "s3cret", HostKeySHA256: "SHA256:wrong"}
	if _, err := Run(ctx, tgt, "echo hi"); !errors.Is(err, ErrHostKey) {
		t.Fatalf("wrong host key = %v", err)
	}
	if f.authTries.Load() != 0 {
		t.Fatal("the password was sent to a host whose key did not match")
	}
	tgt.HostKeySHA256 = fp
	script := Script("https://one.example.com", "dsone1.abc")
	res, err := Run(ctx, tgt, script)
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Output, "running") {
		t.Fatalf("run = %+v %v", res, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.command != "sudo -n sh -s" || strings.Contains(f.command, "dsone1") {
		t.Fatalf("command = %q (the code must not be on the command line)", f.command)
	}
	if f.stdin != script || !strings.Contains(f.stdin, "TOKEN=dsone1.abc") ||
		!strings.Contains(f.stdin, "'https://one.example.com/downloads/agent'") {
		t.Fatalf("stdin = %q", f.stdin)
	}
	if _, err := Run(ctx, Target{Host: f.addr, Port: f.port, User: "admin", HostKeySHA256: fp}, "x"); !errors.Is(err, ErrNoCredential) {
		t.Fatalf("no credential = %v", err)
	}
}

func TestWindowsPushRunsPowerShellWithTheScriptOnStdin(t *testing.T) {
	old := CheckAddress
	CheckAddress = func(net.IP) error { return nil }
	t.Cleanup(func() { CheckAddress = old })
	f := startSSH(t)
	ctx := context.Background()
	fp, _, err := Probe(ctx, f.addr, f.port)
	if err != nil {
		t.Fatal(err)
	}
	script := WindowsScript("https://one.example.com/", "dsone1.abc")
	if _, err := RunWith(ctx, Target{Host: f.addr, Port: f.port, User: "admin", Password: "s3cret", HostKeySHA256: fp}, WindowsShell, script); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.command != WindowsShell || strings.Contains(f.command, "dsone1") {
		t.Fatalf("command = %q", f.command)
	}
	if f.stdin != script {
		t.Fatal("the script did not arrive on stdin")
	}
}

func TestWindowsScriptShape(t *testing.T) {
	s := WindowsScript("https://one.example.com", "dsone1.abc")
	for _, want := range []string{
		"$base = 'https://one.example.com/downloads/agent'",
		"Get-FileHash -Algorithm SHA256",
		"'TOKEN=dsone1.abc'",
		"$_.kind -eq 'msi'",
		"exit 0",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	// PowerShell reads stdin a line at a time: every block opens and closes
	// on its own line, and lines end CRLF.
	for _, line := range strings.Split(strings.TrimSuffix(s, "\r\n"), "\r\n") {
		if strings.Count(line, "{") != strings.Count(line, "}") || strings.Count(line, "(") != strings.Count(line, ")") {
			t.Errorf("unbalanced line: %s", line)
		}
		if strings.Contains(line, "\n") {
			t.Errorf("bare LF in %q", line)
		}
	}
	if q := WindowsScript("https://x/'; evil", "c"); !strings.Contains(q, "'https://x/''; evil/downloads/agent'") {
		t.Errorf("quote not escaped: %s", q)
	}
}
