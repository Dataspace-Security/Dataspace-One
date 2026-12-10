package infrapatch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"golang.org/x/crypto/ssh"
)

// A network device from any other vendor, reached over SSH for two
// read-only things: its version and its configuration. The host key is
// pinned (SHA256 fingerprint) when the device is registered, so a
// credential is never typed into a machine that merely answers on the
// address. The two commands are the administrator's, limited to read-only
// verbs; there is no upgrade over SSH: that is a guided manual step.

// Defaults for a device that does not say otherwise.
const (
	defaultVersionCommand = "show version"
	defaultBackupCommand  = "show running-config"
)

var (
	defaultVersionRe = regexp.MustCompile(`(?i)version:?\s+v?([0-9][0-9A-Za-z.()_-]*)`)
	readOnlyVerbs    = []string{"show ", "display ", "get ", "cat "}
)

// CheckReadOnlyCommand accepts a command that starts with a read-only verb
// and holds no shell or CLI chaining.
func CheckReadOnlyCommand(cmd string) error {
	c := strings.TrimSpace(cmd)
	if c == "" {
		return nil
	}
	if strings.ContainsAny(c, ";|&`$<>\n\r") || len(c) > 200 {
		return errf(ErrInvalid, "the command %q may not chain or redirect", c)
	}
	for _, v := range readOnlyVerbs {
		if strings.HasPrefix(strings.ToLower(c), v) {
			return nil
		}
	}
	return errf(ErrInvalid, "the command %q must start with show, display, get or cat", c)
}

type sshDevice struct {
	reach      siem.Reach
	addr       string
	user       string
	pass       string
	hostKey    string
	versionCmd string
	backupCmd  string
	versionRe  *regexp.Regexp
}

func newSSHDevice(reach siem.Reach, t Target, secret []byte) (*sshDevice, error) {
	if t.Config.SSHHostKey == "" {
		return nil, errf(ErrInvalid, "an SSH device needs its host key fingerprint pinned")
	}
	d := &sshDevice{reach: reach, addr: t.Address, user: t.Config.Username, pass: string(secret),
		hostKey: t.Config.SSHHostKey, versionCmd: t.Config.VersionCommand, backupCmd: t.Config.BackupCommand,
		versionRe: defaultVersionRe}
	if !strings.Contains(d.addr, ":") {
		d.addr += ":22"
	}
	if d.versionCmd == "" {
		d.versionCmd = defaultVersionCommand
	}
	if d.backupCmd == "" {
		d.backupCmd = defaultBackupCommand
	}
	if t.Config.VersionRegex != "" {
		re, err := regexp.Compile(t.Config.VersionRegex)
		if err != nil || re.NumSubexp() < 1 {
			return nil, errf(ErrInvalid, "version_regex must compile and have one group")
		}
		d.versionRe = re
	}
	return d, nil
}

func (d *sshDevice) run(ctx context.Context, cmd string) ([]byte, error) {
	if err := CheckReadOnlyCommand(cmd); err != nil {
		return nil, err
	}
	dialer := d.reach.Dialer(15 * time.Second)
	conn, err := dialer.DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	}
	cfg := &ssh.ClientConfig{
		User: d.user,
		Auth: []ssh.AuthMethod{ssh.Password(d.pass), ssh.KeyboardInteractive(
			func(_, _ string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range ans {
					ans[i] = d.pass
				}
				return ans, nil
			})},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if ssh.FingerprintSHA256(key) != d.hostKey {
				return errors.New("the device's SSH host key does not match the pinned fingerprint")
			}
			return nil
		},
		Timeout: 15 * time.Second,
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, d.addr, cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: ssh: %v", ErrUnavailable, err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("%w: ssh session: %v", ErrUnavailable, err)
	}
	defer sess.Close()
	var out bytes.Buffer
	sess.Stdout = &limitedBuffer{b: &out, max: MaxResponse}
	if err := sess.Run(cmd); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrUnavailable, cmd, err)
	}
	return out.Bytes(), nil
}

type limitedBuffer struct {
	b   *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.b.Len(); room < len(p) {
		if room > 0 {
			l.b.Write(p[:room])
		}
		return len(p), nil
	}
	return l.b.Write(p)
}

func (d *sshDevice) Facts(ctx context.Context) (DeviceFacts, error) {
	out, err := d.run(ctx, d.versionCmd)
	if err != nil {
		return DeviceFacts{}, err
	}
	m := d.versionRe.FindSubmatch(out)
	if m == nil {
		return DeviceFacts{}, fmt.Errorf("%w: no version in the output of %q", ErrUnavailable, d.versionCmd)
	}
	return DeviceFacts{Version: string(m[1])}, nil
}

func (d *sshDevice) Backup(ctx context.Context) ([]byte, error) { return d.run(ctx, d.backupCmd) }

func (d *sshDevice) Images(context.Context) ([]Image, error) { return nil, nil }

func (d *sshDevice) StartUpgrade(context.Context, string) (string, error) {
	return "", ErrManualUpgrade
}

func (d *sshDevice) PollUpgrade(ctx context.Context, job, version string) (string, bool, error) {
	f, err := d.Facts(ctx)
	if err != nil {
		return job, false, nil
	}
	return job, versionMatches(f.Version, version), nil
}
