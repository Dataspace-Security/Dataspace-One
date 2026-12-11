package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/sysroot"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Diagnostics bundles (PRD 22). When an install keeps failing, an
// administrator asks the device for a bundle: this agent's own record of
// each assignment (its state files), the operating system's installer and
// servicing logs, and the disk and power state. Each log contributes only
// its last diagLogTail bytes, the whole bundle is capped at
// protocol.MaxDiagnosticsBundle, and it is sealed to the key in the request
// before it leaves the machine, so only the server, for a person holding
// patch.diagnostics.read, can open it.
//
// The list of logs is fixed here, never taken from the request: a request
// cannot make the agent read an arbitrary file.

const diagLogTail = 64 << 10

// diagLogs are the installer and servicing logs worth reading, per OS.
func diagLogs(goos string) []string {
	switch goos {
	case "windows":
		win := sysroot.Path()
		if win == "" {
			win = `C:\Windows`
		}
		return []string{
			filepath.Join(win, "Logs", "CBS", "CBS.log"),
			filepath.Join(win, "Logs", "DISM", "dism.log"),
			filepath.Join(win, "SoftwareDistribution", "ReportingEvents.log"),
			filepath.Join(win, "WindowsUpdate.log"),
			filepath.Join(win, "Temp", "MSI*.LOG"),
		}
	case "darwin":
		return []string{"/var/log/install.log", "/Library/Logs/DiagnosticReports/*softwareupdate*"}
	}
	return []string{"/var/log/dpkg.log", "/var/log/apt/term.log", "/var/log/apt/history.log",
		"/var/log/dnf.log", "/var/log/dnf.rpm.log", "/var/log/yum.log", "/var/log/zypp/history"}
}

// DiagLogs is diagLogs for the agent glue.
func DiagLogs(goos string) []string { return diagLogs(goos) }

// DiagnosticsInput is what the bundle is built from; the agent fills it in,
// tests pass fakes.
type DiagnosticsInput struct {
	GOOS      string
	StageDir  string
	Logs      []string
	FreeDisk  func(path string) (int64, error)
	Power     func(ctx context.Context) (PowerStatus, error)
	Now       time.Time
	Request   protocol.DiagnosticsPayload
	MaxBundle int
}

// diagFacts is the facts.json member.
type diagFacts struct {
	OS            string       `json:"os"`
	Arch          string       `json:"arch"`
	CollectedAt   time.Time    `json:"collected_at"`
	SystemVolume  string       `json:"system_volume"`
	FreeDiskBytes int64        `json:"free_disk_bytes"`
	DiskError     string       `json:"disk_error,omitempty"`
	Power         *PowerStatus `json:"power,omitempty"`
	PowerError    string       `json:"power_error,omitempty"`
	Deployment    string       `json:"deployment,omitempty"`
	Skipped       []string     `json:"skipped,omitempty"`
}

// BuildDiagnostics writes the gzip tar. Members that would pass the cap are
// left out and named in facts.json.
func BuildDiagnostics(ctx context.Context, in DiagnosticsInput) ([]byte, error) {
	maxB := in.MaxBundle
	if maxB <= 0 {
		maxB = protocol.MaxDiagnosticsBundle
	}
	facts := diagFacts{OS: in.GOOS, Arch: runtime.GOARCH, CollectedAt: in.Now.UTC(), SystemVolume: systemVolume(),
		Deployment: in.Request.DeploymentID}
	if in.FreeDisk != nil {
		if n, err := in.FreeDisk(facts.SystemVolume); err == nil {
			facts.FreeDiskBytes = n
		} else {
			facts.DiskError = err.Error()
		}
	}
	if in.Power != nil {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if p, err := in.Power(pctx); err == nil {
			facts.Power = &p
		} else {
			facts.PowerError = err.Error()
		}
		cancel()
	}

	type member struct {
		name string
		data []byte
	}
	var members []member
	// The agent's own state of each assignment: small JSON files.
	if in.StageDir != "" {
		states, _ := filepath.Glob(filepath.Join(in.StageDir, "*", stateFile))
		sort.Strings(states)
		for _, p := range states {
			if b := readTail(p, 16<<10); len(b) > 0 {
				members = append(members, member{"agent/" + filepath.Base(filepath.Dir(p)) + ".json", b})
			}
		}
	}
	for _, pattern := range in.Logs {
		matches, _ := filepath.Glob(pattern)
		sort.Strings(matches)
		if len(matches) > 5 {
			matches = matches[len(matches)-5:] // the newest names sort last for MSI*.LOG
		}
		for _, p := range matches {
			if b := readTail(p, diagLogTail); len(b) > 0 {
				members = append(members, member{"logs/" + filepath.Base(p), b})
			}
		}
	}

	build := func(ms []member, f diagFacts) ([]byte, error) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		fj, _ := json.MarshalIndent(f, "", "  ")
		all := append([]member{{"facts.json", fj}}, ms...)
		for _, m := range all {
			if err := tw.WriteHeader(&tar.Header{Name: m.name, Mode: 0o600, Size: int64(len(m.data)), ModTime: in.Now}); err != nil {
				return nil, err
			}
			if _, err := tw.Write(m.data); err != nil {
				return nil, err
			}
		}
		if err := tw.Close(); err != nil {
			return nil, err
		}
		if err := gz.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	// Drop the largest logs until it fits.
	for {
		out, err := build(members, facts)
		if err != nil {
			return nil, err
		}
		if len(out) <= maxB || len(members) == 0 {
			return out, nil
		}
		big := 0
		for i := range members {
			if len(members[i].data) > len(members[big].data) {
				big = i
			}
		}
		facts.Skipped = append(facts.Skipped, members[big].name)
		members = append(members[:big], members[big+1:]...)
	}
}

// readTail reads at most n bytes from the end of a regular file.
func readTail(path string, n int64) []byte {
	f, err := os.Open(path) // #nosec G304 -- a fixed list of system log paths
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	if fi.Size() > n {
		if _, err := f.Seek(fi.Size()-n, io.SeekStart); err != nil {
			return nil
		}
	}
	b, _ := io.ReadAll(io.LimitReader(f, n))
	return b
}

// SealedDiagnostics builds the bundle for a request and seals it.
func (m *Manager) SealedDiagnostics(ctx context.Context, req protocol.DiagnosticsPayload) (protocol.DiagnosticsResult, error) {
	plain, err := BuildDiagnostics(ctx, DiagnosticsInput{
		GOOS: runtime.GOOS, StageDir: m.store.Root, Logs: diagLogs(runtime.GOOS),
		FreeDisk: freeDiskBytes, Power: readPower, Now: m.now(), Request: req,
	})
	if err != nil {
		return protocol.DiagnosticsResult{}, err
	}
	sealed, err := protocol.SealTo(req.PublicKey, plain)
	if err != nil {
		return protocol.DiagnosticsResult{}, err
	}
	return protocol.DiagnosticsResult{Sealed: sealed, Size: len(plain)}, nil
}
