package infrapatch

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// fakeSSHDevice is an in-process SSH server answering exec requests from a
// table, standing in for a switch's CLI.
type fakeSSHDevice struct {
	addr        string
	fingerprint string
	mu          sync.Mutex
	ran         []string
}

func newFakeSSHDevice(t *testing.T, password string, answers map[string]string) *fakeSSHDevice {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) != password {
			return nil, errors.New("denied")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeSSHDevice{addr: ln.Addr().String(), fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, cfg, answers)
		}
	}()
	return f
}

func (f *fakeSSHDevice) serve(c net.Conn, cfg *ssh.ServerConfig, answers map[string]string) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		c.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for r := range creqs {
				if r.Type != "exec" {
					r.Reply(false, nil)
					continue
				}
				n := binary.BigEndian.Uint32(r.Payload[:4])
				cmd := string(r.Payload[4 : 4+n])
				f.mu.Lock()
				f.ran = append(f.ran, cmd)
				f.mu.Unlock()
				r.Reply(true, nil)
				out, ok := answers[cmd]
				code := uint32(0)
				if !ok {
					code = 1
				}
				ch.Write([]byte(out))
				st := make([]byte, 4)
				binary.BigEndian.PutUint32(st, code)
				ch.SendRequest("exit-status", false, st)
				return
			}
		}()
	}
}

func TestSSHDeviceReadsVersionAndBackupWithAPinnedHostKey(t *testing.T) {
	dev := newFakeSSHDevice(t, "pw", map[string]string{
		"show version":        "Arista DCS-7050SX3\nSoftware image version: 4.30.2F\n",
		"show running-config": "! device: leaf1\nhostname leaf1\nusername admin secret sha512 $6$abc\n",
	})
	tg := Target{Kind: KindSSH, Name: "leaf1", Address: dev.addr,
		Config: TargetConfig{Username: "admin", SSHHostKey: dev.fingerprint}}
	ctx := context.Background()
	nd, err := testDrivers.Network(tg, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	facts, err := nd.Facts(ctx)
	if err != nil || facts.Version != "4.30.2F" {
		t.Fatalf("facts = %+v %v", facts, err)
	}
	cfg, err := nd.Backup(ctx)
	if err != nil || !strings.Contains(string(cfg), "hostname leaf1") {
		t.Fatalf("backup = %q %v", cfg, err)
	}
	if _, err := nd.StartUpgrade(ctx, "4.31.0F"); !errors.Is(err, ErrManualUpgrade) {
		t.Fatalf("ssh upgrade = %v", err)
	}

	// Another host key at the same address: refused before any password.
	tg.Config.SSHHostKey = "SHA256:" + strings.Repeat("A", 43)
	nd, _ = testDrivers.Network(tg, []byte("pw"))
	if _, err := nd.Facts(ctx); err == nil {
		t.Fatal("a device with another host key was trusted")
	}
	// No pin at all: not even opened.
	tg.Config.SSHHostKey = ""
	if _, err := testDrivers.Network(tg, []byte("pw")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unpinned ssh device = %v", err)
	}
}

func TestReadOnlyCommandsOnly(t *testing.T) {
	for _, ok := range []string{"", "show version", "display current-configuration", "get system status", "cat /etc/version"} {
		if err := CheckReadOnlyCommand(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"reload", "show version; reload", "show run | redirect flash:x", "copy run start", "show `id`"} {
		if err := CheckReadOnlyCommand(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
