// Package agentpush installs the agent on a Linux machine over SSH from the
// control plane (PRD 33: deploy to machines discovery found without it).
//
// It is for self-hosted control planes that can reach the machines; a SaaS
// control plane cannot see into a customer's network, and deployments there
// use GPO, Intune, an MDM or the install command instead.
//
// What it guarantees:
//   - The SSH host key is checked against a SHA-256 fingerprint the operator
//     confirmed; nothing, credentials included, is sent to a host that does
//     not present it. Probe fetches the fingerprint without authenticating.
//   - Credentials are used for the one connection and never stored or logged.
//   - The enrolment code travels inside the script on the session's stdin,
//     never on a command line another user could read with ps.
//   - Loopback, link-local (cloud metadata), multicast and unspecified
//     addresses are refused.
package agentpush

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Target is one machine and the credential to reach it.
type Target struct {
	Host string
	Port int
	User string
	// Password or PrivateKey (PEM, optionally with Passphrase).
	Password   string
	PrivateKey string
	Passphrase string
	// HostKeySHA256 is the confirmed fingerprint, "SHA256:<base64>".
	HostKeySHA256 string
}

var (
	ErrHostRefused    = errors.New("agentpush: that address may not be pushed to")
	ErrHostKey        = errors.New("agentpush: the host key does not match the confirmed fingerprint")
	ErrNoCredential   = errors.New("agentpush: a password or a private key is required")
	errProbeCollected = errors.New("agentpush: host key collected")
)

// Timeout bounds one push end to end.
const Timeout = 10 * time.Minute

// CheckAddress refuses addresses a push must never reach. A variable so
// tests can reach a server on loopback.
var CheckAddress = func(ip net.IP) error {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return ErrHostRefused
	}
	return nil
}

var lookupIP = net.DefaultResolver.LookupIP

// resolve returns the first permitted address for host.
func resolve(ctx context.Context, host string, port int) (string, error) {
	if host == "" || strings.ContainsAny(host, " /\\@") {
		return "", ErrHostRefused
	}
	if port <= 0 || port > 65535 {
		return "", fmt.Errorf("agentpush: port %d", port)
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		found, err := lookupIP(ctx, "ip", host)
		if err != nil {
			return "", fmt.Errorf("agentpush: resolve %s: %w", host, err)
		}
		ips = found
	}
	for _, ip := range ips {
		if CheckAddress(ip) != nil {
			return "", ErrHostRefused
		}
	}
	if len(ips) == 0 {
		return "", ErrHostRefused
	}
	return net.JoinHostPort(ips[0].String(), strconv.Itoa(port)), nil
}

// Fingerprint is a key's "SHA256:<base64>" form, as ssh-keygen -l prints it.
func Fingerprint(k ssh.PublicKey) string {
	sum := sha256.Sum256(k.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// Probe connects only far enough to read the host key and returns its
// fingerprint and type. No credential is offered.
func Probe(ctx context.Context, host string, port int) (fingerprint, keyType string, err error) {
	addr, err := resolve(ctx, host, port)
	if err != nil {
		return "", "", err
	}
	cfg := &ssh.ClientConfig{
		User: "probe",
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			fingerprint, keyType = Fingerprint(k), k.Type()
			return errProbeCollected
		},
		Timeout: 15 * time.Second,
	}
	conn, err := dial(ctx, addr, cfg)
	if conn != nil {
		conn.Close()
	}
	if fingerprint != "" {
		return fingerprint, keyType, nil
	}
	return "", "", fmt.Errorf("agentpush: could not read the host key: %w", err)
}

func dial(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	d := net.Dialer{Timeout: cfg.Timeout}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c, chans, reqs, err := ssh.NewClientConn(nc, addr, cfg)
	if err != nil {
		nc.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// Result is what the remote install said.
type Result struct {
	ExitCode int    `json:"exit_code"`
	Output   string `json:"output"` // the last lines, for the operator
}

// Remote commands that read the install script from stdin.
const (
	// LinuxShell needs root or passwordless sudo: a sudo password would have
	// to share stdin with the script.
	LinuxShell = "sudo -n sh -s"
	// WindowsShell runs in the OpenSSH session, which Windows elevates for a
	// member of Administrators.
	WindowsShell = "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -"
)

// Run connects to t (refusing any other host key) and runs script through
// LinuxShell. RunWith takes the remote command.
func Run(ctx context.Context, t Target, script string) (Result, error) {
	return RunWith(ctx, t, LinuxShell, script)
}

// RunWith is Run with the remote command that reads the script from stdin.
func RunWith(ctx context.Context, t Target, command, script string) (Result, error) {
	addr, err := resolve(ctx, t.Host, t.Port)
	if err != nil {
		return Result{}, err
	}
	var auth []ssh.AuthMethod
	if t.PrivateKey != "" {
		var signer ssh.Signer
		if t.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(t.PrivateKey), []byte(t.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(t.PrivateKey))
		}
		if err != nil {
			return Result{}, fmt.Errorf("agentpush: the private key does not parse: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if t.Password != "" {
		auth = append(auth, ssh.Password(t.Password))
	}
	if len(auth) == 0 {
		return Result{}, ErrNoCredential
	}
	want := strings.TrimSpace(t.HostKeySHA256)
	cfg := &ssh.ClientConfig{
		User: t.User,
		Auth: auth,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if want == "" || Fingerprint(k) != want {
				return ErrHostKey
			}
			return nil
		},
		Timeout: 15 * time.Second,
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	client, err := dial(ctx, addr, cfg)
	if err != nil {
		if errors.Is(err, ErrHostKey) || strings.Contains(err.Error(), ErrHostKey.Error()) {
			return Result{}, ErrHostKey
		}
		return Result{}, fmt.Errorf("agentpush: connect: %w", err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return Result{}, err
	}
	defer sess.Close()
	var out bytes.Buffer
	sess.Stdout = &limited{w: &out, n: 64 << 10}
	sess.Stderr = sess.Stdout
	sess.Stdin = strings.NewReader(script)
	done := make(chan error, 1)
	go func() { done <- sess.Run(command) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return Result{ExitCode: -1, Output: tail(out.String())}, ctx.Err()
	case err = <-done:
	}
	res := Result{Output: tail(out.String())}
	var ee *ssh.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitStatus()
	default:
		res.ExitCode = -1
		return res, fmt.Errorf("agentpush: run: %w", err)
	}
	return res, nil
}

type limited struct {
	w *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		if len(p) > room {
			l.w.Write(p[:room])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}

func tail(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > 30 {
		lines = lines[len(lines)-30:]
	}
	return strings.Join(lines, "\n")
}

// Script is the remote install: it picks the agent package for the machine's
// package manager and architecture from the server's installers.json, checks
// its SHA-256 against that manifest, writes the enrolment settings (mode 600,
// root's), and installs it; the package's own post-install enrols and starts
// the service (docs/deploy/linux.md). base is the server's origin; code is a
// single-use enrolment code.
func Script(base, code string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	return `set -eu
BASE=` + q(strings.TrimRight(base, "/")+"/downloads/agent") + `
umask 077
if ! command -v systemctl >/dev/null 2>&1; then echo "no systemd: the agent needs it" >&2; exit 20; fi
case "$(uname -m)" in
  x86_64|amd64) DEBARCH=amd64; RPMARCH=x86_64 ;;
  aarch64|arm64) DEBARCH=arm64; RPMARCH=aarch64 ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 21 ;;
esac
if command -v dpkg >/dev/null 2>&1; then KIND=deb; ARCH=$DEBARCH
elif command -v rpm >/dev/null 2>&1; then KIND=rpm; ARCH=$RPMARCH
else echo "neither dpkg nor rpm found" >&2; exit 22; fi
if command -v curl >/dev/null 2>&1; then GET="curl -fsSL"; else GET="wget -qO-"; fi
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
$GET "$BASE/installers.json" | tr -d '\n' | sed 's/},[[:space:]]*{/}\n{/g' > "$TMP/list"
LINE=$(grep "\"kind\": *\"$KIND\"" "$TMP/list" | grep -E "\"arch\": *\"($ARCH|$DEBARCH)\"" | head -n 1 || true)
FILE=$(printf '%s' "$LINE" | sed -n 's/.*"file": *"\([^"]*\)".*/\1/p')
SUM=$(printf '%s' "$LINE" | sed -n 's/.*"sha256": *"\([0-9a-f]*\)".*/\1/p')
case "$FILE" in ""|*/*|*..*) echo "this server publishes no $KIND package for $ARCH" >&2; exit 23 ;; esac
$GET "$BASE/$FILE" > "$TMP/$FILE"
echo "$SUM  $TMP/$FILE" | sha256sum -c - >/dev/null || { echo "checksum mismatch for $FILE" >&2; exit 24; }
install -d -m 755 /etc/dssone
install -m 600 -o root -g root /dev/null /etc/dssone/agent.env
cat > /etc/dssone/agent.env <<'DSSONE_ENV'
TOKEN=` + code + `
DSSONE_ENV
if [ "$KIND" = deb ]; then DEBIAN_FRONTEND=noninteractive apt-get install -y "$TMP/$FILE" || dpkg -i "$TMP/$FILE"
else dnf install -y "$TMP/$FILE" 2>/dev/null || yum install -y "$TMP/$FILE" || rpm -U --replacepkgs "$TMP/$FILE"; fi
rm -f /etc/dssone/agent.env
systemctl is-active --quiet DataspaceDLPAgent && echo "agent installed and running"
`
}

// WindowsScript installs the MSI on Windows through its built-in OpenSSH
// server: picks the MSI for the machine's architecture from installers.json,
// checks its SHA-256, and runs msiexec with the code as TOKEN (which the MSI
// keeps out of its logs). One statement per line, as PowerShell reads a
// script from stdin. The account must be a member of Administrators.
func WindowsScript(base, code string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	lines := []string{
		`$ErrorActionPreference = 'Stop'`,
		`$ProgressPreference = 'SilentlyContinue'`,
		`[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12`,
		`$base = ` + q(strings.TrimRight(base, "/")+"/downloads/agent"),
		`$arch = switch ($env:PROCESSOR_ARCHITECTURE) { 'AMD64' { 'amd64' } 'ARM64' { 'arm64' } default { 'x86' } }`,
		`$m = Invoke-RestMethod -UseBasicParsing "$base/installers.json"`,
		`$i = $m.installers | Where-Object { $_.kind -eq 'msi' -and $_.arch -eq $arch } | Select-Object -First 1`,
		`if (-not $i) { [Console]::Error.WriteLine("this server publishes no MSI for $arch"); exit 23 }`,
		`if ($i.file -match '[\\/]' -or $i.file -match '\.\.') { [Console]::Error.WriteLine('bad installer name'); exit 23 }`,
		`$f = Join-Path $env:TEMP $i.file`,
		`Invoke-WebRequest -UseBasicParsing "$base/$($i.file)" -OutFile $f`,
		`if ((Get-FileHash -Algorithm SHA256 $f).Hash.ToLower() -ne $i.sha256) { Remove-Item $f -Force; [Console]::Error.WriteLine("checksum mismatch for $($i.file)"); exit 24 }`,
		`$p = Start-Process msiexec.exe -ArgumentList @('/i', ('"' + $f + '"'), ` + q("TOKEN="+code) + `, '/quiet', '/norestart') -Wait -PassThru`,
		`Remove-Item $f -Force`,
		`if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) { [Console]::Error.WriteLine("msiexec exit $($p.ExitCode)"); exit $p.ExitCode }`,
		`Write-Output 'agent installed'`,
		`exit 0`,
		``,
	}
	return strings.Join(lines, "\r\n")
}
