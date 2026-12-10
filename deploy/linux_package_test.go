package deploy_test

// Checks on the Linux and macOS packaging (deploy/linux, deploy/unix,
// deploy/macos/scripts) that do not need a package manager.
//
// The packaged systemd unit is a second copy of text the agent also writes
// itself (`install` -> service.SystemdUnit), so it is compared against what
// the agent renders: the copy that drifts is the one nobody looks at.
//
// The maintainer scripts are run here with a stand-in agent that records how
// it was called. That covers their decisions (when to enrol, with which
// flags, where the token goes, when to keep out of the way) on any machine
// with a POSIX shell. Installing the real packages is
// scripts/test-linux-package.sh and scripts/test-linux-package-systemd.sh,
// which need docker and run in .github/workflows/install-matrix.yml.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/service"
	"github.com/dataspace-security/dssone/internal/protocol"
)

const (
	packagedBinary = "/usr/bin/dssone-agent"
	packagedUnit   = "linux/dssone-agent.service"
)

func TestPackagedUnitIsWhatTheAgentWrites(t *testing.T) {
	raw, err := os.ReadFile(packagedUnit)
	if err != nil {
		t.Fatal(err)
	}
	var body []string
	for _, line := range strings.SplitAfter(string(raw), "\n") {
		if strings.HasPrefix(line, "#") && len(body) == 0 {
			continue // the explanatory header
		}
		body = append(body, line)
	}

	// /var/lib/dssone is config.SystemDataDir() on Linux; spelled out
	// because this test also runs on a developer's Mac or Windows machine.
	want, err := service.Definition{Executable: packagedBinary, DataDir: "/var/lib/dssone"}.SystemdUnit()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(body, ""); got != want {
		t.Errorf("%s has drifted from internal/agent/service.SystemdUnit.\n--- packaged\n%s\n--- agent renders\n%s",
			packagedUnit, got, want)
	}
	if runtime.GOOS == "linux" && config.SystemDataDir() != "/var/lib/dssone" {
		t.Errorf("the system data directory moved to %s; update the packaged unit and docs/deploy/linux.md",
			config.SystemDataDir())
	}
	if !strings.Contains(packagedUnit, service.UnitName+".service") {
		t.Errorf("the packaged unit is not named after the service (%s)", service.UnitName)
	}
}

func TestNfpmConfigNamesRealFiles(t *testing.T) {
	raw, err := os.ReadFile("linux/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg := string(raw)
	for _, want := range []string{
		"dst: " + packagedBinary,
		"dst: /usr/lib/systemd/system/" + service.UnitName + ".service",
		"src: deploy/linux/" + service.UnitName + ".service",
		"postinstall: deploy/unix/postinstall.sh",
		"preremove: deploy/linux/preremove.sh",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("deploy/linux/nfpm.yaml has no %q", want)
		}
	}
	// nfpm resolves sources from the repository root; these are relative to
	// this directory.
	if strings.Contains(cfg, service.LegacyName) {
		t.Errorf("deploy/linux/nfpm.yaml still ships the legacy %s unit", service.LegacyName)
	}
	for _, f := range []string{packagedUnit, "unix/postinstall.sh", "linux/preremove.sh", "unix/agent.env.example"} {
		info, err := os.Stat(f)
		if err != nil {
			t.Errorf("nfpm.yaml names deploy/%s: %v", f, err)
			continue
		}
		if strings.HasSuffix(f, ".sh") && runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
			t.Errorf("deploy/%s is not executable", f)
		}
	}
	// The env file the scripts read must not be one the package owns, or dpkg
	// stops at a conffile prompt on an unattended install.
	if strings.Contains(cfg, "dst: /etc/dssone/agent.env\n") {
		t.Error("the package must not own /etc/dssone/agent.env")
	}
}

func TestPostinstallHandsTheTokenOverInTheEnvironment(t *testing.T) {
	// The agent reads this variable when -token is absent; if it were renamed
	// the package would enrol nothing, with an error about a missing token.
	src, err := os.ReadFile("../cmd/dssone-agent/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `os.Getenv("DLP_ENROLLMENT_TOKEN")`) {
		t.Fatal("dssone-agent no longer reads DLP_ENROLLMENT_TOKEN, which the package scripts use")
	}
	for _, f := range []string{"unix/postinstall.sh", "macos/jamf/install-agent.sh"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `-token "$TOKEN"`) {
			t.Errorf("deploy/%s passes the token on the command line, where ps shows it", f)
		}
	}
}

// fakeAgent writes a stand-in dssone-agent that appends each call's argv and
// DLP_ENROLLMENT_TOKEN to calls, reports enrolment when enrolled is true, and
// exits with installRC from install.
func fakeAgent(t *testing.T, dir string, enrolled bool, installRC string) (agent, calls string) {
	t.Helper()
	agent = filepath.Join(dir, "dssone-agent")
	calls = filepath.Join(dir, "calls")
	status := `echo "not enrolled"`
	if enrolled {
		status = `echo "device_id:   d-1"`
	}
	script := `#!/bin/sh
{ printf 'argv:'; for a in "$@"; do printf ' [%s]' "$a"; done; printf '\n'; printf 'env-token: [%s]\n' "${DLP_ENROLLMENT_TOKEN:-}"; } >>"` + calls + `"
case "$1" in
  status) ` + status + ` ;;
  install) echo "fake install"; exit ` + installRC + ` ;;
  find-download-code) [ -n "${FAKE_DOWNLOAD_CODE:-}" ] && echo "$FAKE_DOWNLOAD_CODE" && exit 0; exit 1 ;;
  prompt-organisation-link) [ -n "${FAKE_PROMPT_CODE:-}" ] && echo "$FAKE_PROMPT_CODE" && exit 0; exit 1 ;;
  uninstall) echo "${FAKE_UNINSTALL_OUT:-fake uninstall}"; exit "${FAKE_UNINSTALL_RC:-0}" ;;
esac
`
	if err := os.WriteFile(agent, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return agent, calls
}

type scriptRun struct {
	out   string
	calls string
	err   error
}

func runScript(t *testing.T, script string, env map[string]string, args ...string) scriptRun {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the package scripts are POSIX shell")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	cmd := exec.Command(sh, append([]string{script}, args...)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	calls, _ := os.ReadFile(env["CALLS_FILE"])
	return scriptRun{out: string(out), calls: string(calls), err: err}
}

func TestPostinstallDecisions(t *testing.T) {
	const secret = "dsdlp_ent_unit_test_secret"
	cases := []struct {
		name       string
		envFile    string // contents; "" means no file
		envMode    os.FileMode
		enrolled   bool
		systemd    bool
		installRC  string
		args       []string
		wantCall   string // substring of the recorded install argv; "" means install must not run
		wantToken  bool   // DLP_ENROLLMENT_TOKEN carried the secret to install
		wantOutput string
		// downloaded: the package was double-clicked from a download that
		// carries the code (find-download-code answers it).
		downloaded bool
		// codeInPackage: the .deb carried the code inside it.
		codeInPackage bool
		// prompted: nothing came with the file; the person entered the link.
		prompted bool
		// legacyUnit: an agent from before the DSS One name registered
		// DataspaceDLPAgent.service, which the upgrade must remove.
		legacyUnit bool
	}{
		{
			name: "upgrade from the legacy DataspaceDLPAgent unit: removed, then re-registered", systemd: true, enrolled: true,
			legacyUnit: true, args: []string{"configure", "0.0.1"}, wantCall: "argv: [install]",
			wantOutput: "stopped and removed the previous agent's service (DataspaceDLPAgent)",
		},
		{
			name: "nothing came with the file: the person is asked for the link", systemd: true, args: []string{"configure"},
			prompted: true,
			wantCall: "argv: [install]\n", wantToken: true,
			wantOutput: "the organisation link the person entered",
		},
		{
			name: "a stamped .deb: the code inside the package, then emptied", systemd: true, args: []string{"configure"},
			codeInPackage: true,
			wantCall:      "argv: [install]\n", wantToken: true,
			wantOutput: "came inside the downloaded package",
		},
		{
			name: "double-clicked download: the code comes with it", systemd: true, args: []string{"configure"},
			downloaded: true,
			wantCall:   "argv: [install]\n", wantToken: true,
			wantOutput: "came with the downloaded installer",
		},
		{
			name: "no env file", systemd: true, args: []string{"configure"},
			wantOutput: "installed, not enrolled",
		},
		{
			name: "token, server and proxy", systemd: true, args: []string{"configure"},
			envFile:  "TOKEN=" + secret + "\nSERVER=https://dlp.example:8443\nPROXY=proxy.corp:3128\n",
			wantCall: "argv: [install] [-server] [https://dlp.example:8443] [-proxy] [proxy.corp:3128]", wantToken: true,
			wantOutput: "enrolled and running",
		},
		{
			name: "enrolment code alone, quoted, CRLF, export", systemd: true, args: []string{"1"},
			envFile:  "# comment\r\nexport TOKEN=\"" + secret + "\"\r\n  SERVER=\r\n",
			wantCall: "argv: [install]\n", wantToken: true,
		},
		{
			name: "token but no systemd (image build)", systemd: false, args: []string{"configure"},
			envFile:    "TOKEN=" + secret + "\n",
			wantOutput: "systemd is not running here",
		},
		{
			name: "env file writable by others is ignored", systemd: true, args: []string{"configure"},
			envFile: "TOKEN=" + secret + "\n", envMode: 0o666,
			wantOutput: "ignoring",
		},
		{
			name: "readable by others: used, with a warning", systemd: true, args: []string{"configure"},
			envFile: "TOKEN=" + secret + "\n", envMode: 0o644,
			wantCall: "argv: [install]", wantToken: true, wantOutput: "readable by other users",
		},
		{
			name: "already enrolled: re-register without a token", systemd: true, enrolled: true, args: []string{"configure", "0.0.1"},
			envFile:  "TOKEN=" + secret + "\nPROXY=none\n",
			wantCall: "argv: [install] [-proxy] [none]", wantOutput: "already enrolled",
		},
		{
			name: "enrolment fails: package install still succeeds", systemd: true, installRC: "1", args: []string{"configure"},
			envFile:  "TOKEN=" + secret + "\n",
			wantCall: "argv: [install]", wantToken: true, wantOutput: "enrolment FAILED",
		},
		{
			name: "deb abort-upgrade does nothing", systemd: true, args: []string{"abort-upgrade", "0.0.2"},
			envFile: "TOKEN=" + secret + "\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			rc := tc.installRC
			if rc == "" {
				rc = "0"
			}
			agent, calls := fakeAgent(t, dir, tc.enrolled, rc)
			envPath := filepath.Join(dir, "agent.env")
			if tc.envFile != "" {
				mode := tc.envMode
				if mode == 0 {
					mode = 0o600
				}
				if err := os.WriteFile(envPath, []byte(tc.envFile), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(envPath, mode); err != nil { // WriteFile's mode is masked by umask
					t.Fatal(err)
				}
			}
			systemdDir := filepath.Join(dir, "no-systemd")
			if tc.systemd {
				systemdDir = dir
			}
			unitDir := filepath.Join(dir, "units")
			legacyUnit := filepath.Join(unitDir, service.LegacyName+".service")
			if tc.legacyUnit {
				if err := os.MkdirAll(unitDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(legacyUnit, []byte("[Unit]\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			env := map[string]string{
				"DSSONE_AGENT":            agent,
				"DSSONE_ENV_FILE":         envPath,
				"DSSONE_INSTALL_LOG":      filepath.Join(dir, "install.log"),
				"DSSONE_SYSTEMD_DIR":      systemdDir,
				"DSSONE_SYSTEMD_UNIT_DIR": unitDir,
				"DSSONE_SYSTEMCTL":        "true",
				"CALLS_FILE":              calls,
				"DSSONE_NO_PROMPT":        "1",
			}
			if tc.downloaded {
				env["FAKE_DOWNLOAD_CODE"] = secret
			}
			if tc.prompted {
				env["FAKE_PROMPT_CODE"] = secret
				delete(env, "DSSONE_NO_PROMPT")
			}
			codeFile := filepath.Join(dir, "enrolment-code")
			env["DSSONE_CODE_FILE"] = codeFile
			if tc.codeInPackage {
				if err := os.WriteFile(codeFile, []byte(secret+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r := runScript(t, "unix/postinstall.sh", env, tc.args...)
			if r.err != nil {
				t.Fatalf("postinstall exited non-zero (%v); it must never fail the package:\n%s", r.err, r.out)
			}
			installed := strings.Contains(r.calls, "argv: [install]")
			switch {
			case tc.wantCall == "" && installed:
				t.Errorf("install ran but should not have:\n%s", r.calls)
			case tc.wantCall != "" && !strings.Contains(r.calls, tc.wantCall):
				t.Errorf("want a call containing %q, got:\n%s", tc.wantCall, r.calls)
			}
			if got := strings.Contains(r.calls, "env-token: ["+secret+"]"); got != tc.wantToken {
				t.Errorf("token in DLP_ENROLLMENT_TOKEN = %v, want %v:\n%s", got, tc.wantToken, r.calls)
			}
			if strings.Contains(r.calls, "] ["+secret+"]") || strings.Contains(r.calls, "[-token]") {
				t.Errorf("the token was passed on the command line:\n%s", r.calls)
			}
			if strings.Contains(r.out, secret) {
				t.Errorf("the token appears in the script's output:\n%s", r.out)
			}
			if log, _ := os.ReadFile(filepath.Join(dir, "install.log")); strings.Contains(string(log), secret) {
				t.Errorf("the token appears in the install log")
			}
			if tc.wantOutput != "" && !strings.Contains(r.out, tc.wantOutput) {
				t.Errorf("output lacks %q:\n%s", tc.wantOutput, r.out)
			}
			if b, err := os.ReadFile(codeFile); err == nil && len(b) != 0 {
				t.Errorf("the packaged code was left on disk: %q", b)
			}
			if _, err := os.Stat(legacyUnit); tc.legacyUnit && err == nil {
				t.Errorf("the legacy unit %s was not removed", legacyUnit)
			}
		})
	}
}

func TestPreremoveOnlyUninstallsOnRemoval(t *testing.T) {
	for _, tc := range []struct {
		arg       string
		uninstall bool
	}{
		{"remove", true},
		{"purge", true},
		{"0", true}, // rpm: erase
		{"upgrade", false},
		{"1", false}, // rpm: upgrade, runs after the new package's %post
		{"failed-upgrade", false},
		{"deconfigure", false},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			dir := t.TempDir()
			agent, calls := fakeAgent(t, dir, true, "0")
			r := runScript(t, preremoveFor(t, dir, agent, filepath.Join(dir, "data")), map[string]string{
				"DSSONE_INSTALL_LOG": filepath.Join(dir, "install.log"),
				"CALLS_FILE":         calls,
			}, tc.arg)
			if r.err != nil {
				t.Fatalf("preremove exited non-zero (%v):\n%s", r.err, r.out)
			}
			if got := strings.Contains(r.calls, "argv: [uninstall]\n"); got != tc.uninstall {
				t.Errorf("uninstall ran = %v, want %v:\n%s", got, tc.uninstall, r.calls)
			}
			if strings.Contains(r.calls, "-purge") {
				t.Error("preremove purged the identity; removal must keep it")
			}
		})
	}
}

// Tamper protection: the uninstall code reaches the agent when it is given,
// a refusal keeps the package (the pre-remove fails, as the MSI's rollback
// does), and any other failure still lets the package go.
func TestPreremoveAndTheUninstallCode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		env      map[string]string
		wantArgv string
		wantFail bool
		wantOut  string
	}{
		{
			name:     "no code, not protected",
			wantArgv: "argv: [uninstall]\n",
		},
		{
			name:     "code given",
			env:      map[string]string{"DSSONE_UNINSTALL_CODE": "ABCD-EFGH-IJKL-MNOP"},
			wantArgv: "argv: [uninstall] [-code] [ABCD-EFGH-IJKL-MNOP]\n",
		},
		{
			name: "refused by tamper protection",
			env: map[string]string{
				"FAKE_UNINSTALL_OUT": `level=ERROR msg=fatal err="uninstall refused: tamper protection is on"`,
				"FAKE_UNINSTALL_RC":  "1",
			},
			wantArgv: "argv: [uninstall]\n",
			wantFail: true,
			wantOut:  "DSSONE_UNINSTALL_CODE=<code>",
		},
		{
			name: "some other failure",
			env: map[string]string{
				"FAKE_UNINSTALL_OUT": "systemctl: not found",
				"FAKE_UNINSTALL_RC":  "1",
			},
			wantArgv: "argv: [uninstall]\n",
			wantOut:  "removing the package anyway",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			agent, calls := fakeAgent(t, dir, true, "0")
			env := map[string]string{
				"DSSONE_INSTALL_LOG": filepath.Join(dir, "install.log"),
				"CALLS_FILE":         calls,
			}
			for k, v := range tc.env {
				env[k] = v
			}
			r := runScript(t, preremoveFor(t, dir, agent, filepath.Join(dir, "data")), env, "remove")
			if failed := r.err != nil; failed != tc.wantFail {
				t.Fatalf("preremove failed = %v, want %v:\n%s", failed, tc.wantFail, r.out)
			}
			if !strings.Contains(r.calls, tc.wantArgv) {
				t.Errorf("agent called with:\n%s\nwant %q", r.calls, tc.wantArgv)
			}
			if tc.wantOut != "" && !strings.Contains(r.out, tc.wantOut) {
				t.Errorf("output lacks %q:\n%s", tc.wantOut, r.out)
			}
			if code := tc.env["DSSONE_UNINSTALL_CODE"]; code != "" {
				if strings.Contains(r.out, code) {
					t.Error("the uninstall code appears in the removal output")
				}
				if log, _ := os.ReadFile(filepath.Join(dir, "install.log")); strings.Contains(string(log), code) {
					t.Error("the uninstall code appears in the install log")
				}
			}
		})
	}
}

// preremoveFor writes a copy of linux/preremove.sh with its fixed agent and
// data-directory paths pointed at a test's own. The shipped script takes
// neither from the environment (see TestPreremoveIgnoresAnAgentOverride).
func preremoveFor(t *testing.T, dir, agent, dataDir string) string {
	t.Helper()
	raw, err := os.ReadFile("linux/preremove.sh")
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for from, to := range map[string]string{
		"\nAGENT=/usr/bin/dssone-agent\n": "\nAGENT=" + agent + "\n",
		"\nDATA_DIR=/var/lib/dssone\n":    "\nDATA_DIR=" + dataDir + "\n",
	} {
		if !strings.Contains(body, from) {
			t.Fatalf("linux/preremove.sh no longer has the line %q", strings.TrimSpace(from))
		}
		body = strings.Replace(body, from, to, 1)
	}
	path := filepath.Join(dir, "preremove.sh")
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// `sudo DSSONE_AGENT=/bin/true apt-get remove dssone-agent` used to let
// /bin/true answer for the agent, and the code was never checked. The
// override is gone: a refusing agent still refuses whatever the environment
// says.
func TestPreremoveIgnoresAnAgentOverride(t *testing.T) {
	raw, err := os.ReadFile("linux/preremove.sh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "${DSSONE_AGENT") {
		t.Error("linux/preremove.sh takes the agent's path from DSSONE_AGENT again")
	}

	dir := t.TempDir()
	agent, calls := fakeAgent(t, dir, true, "0")
	r := runScript(t, preremoveFor(t, dir, agent, filepath.Join(dir, "data")), map[string]string{
		"DSSONE_AGENT":       "/bin/true",
		"DSSONE_INSTALL_LOG": filepath.Join(dir, "install.log"),
		"CALLS_FILE":         calls,
		"FAKE_UNINSTALL_OUT": `level=ERROR msg=fatal err="uninstall refused: tamper protection is on"`,
		"FAKE_UNINSTALL_RC":  "1",
	}, "remove")
	if r.err == nil {
		t.Fatalf("removal went ahead with DSSONE_AGENT=/bin/true:\n%s", r.out)
	}
	if !strings.Contains(r.calls, "argv: [uninstall]") {
		t.Errorf("the real agent was not asked:\n%s", r.calls)
	}
}

// An enrolled machine whose agent binary is already gone at removal had the
// agent taken out around its own uninstall. The removal still succeeds, but
// a tamper report is queued for the console, in the agent's own queue
// format, after anything already waiting there.
func TestPreremoveRecordsAMissingAgentAsTamper(t *testing.T) {
	for _, tc := range []struct {
		name     string
		enrolled bool
		queued   string
		want     int
	}{
		{name: "enrolled", enrolled: true, want: 1},
		{name: "enrolled, reports already queued", enrolled: true,
			queued: `[{"kind":"uninstall_refused","occurred_at":"2026-01-01T00:00:00Z"}]`, want: 2},
		{name: "never enrolled", enrolled: false, want: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data := filepath.Join(dir, "data")
			if err := os.MkdirAll(data, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.enrolled {
				if err := os.WriteFile(filepath.Join(data, "identity.json"), []byte("{}"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.queued != "" {
				if err := os.WriteFile(filepath.Join(data, "tamper-reports.json"), []byte(tc.queued), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r := runScript(t, preremoveFor(t, dir, filepath.Join(dir, "gone", "dssone-agent"), data), map[string]string{
				"DSSONE_INSTALL_LOG": filepath.Join(dir, "install.log"),
				"CALLS_FILE":         filepath.Join(dir, "calls"),
			}, "remove")
			if r.err != nil {
				t.Fatalf("removal failed; a missing binary must not block it:\n%s", r.out)
			}
			body, _ := os.ReadFile(filepath.Join(data, "tamper-reports.json"))
			if tc.want == 0 {
				if len(body) != 0 {
					t.Errorf("a report was queued for a machine that never enrolled: %s", body)
				}
				return
			}
			var reports []protocol.TamperReport
			if err := json.Unmarshal(body, &reports); err != nil {
				t.Fatalf("the queue does not parse as the agent's: %v\n%s", err, body)
			}
			if len(reports) != tc.want {
				t.Fatalf("queued %d reports, want %d: %s", len(reports), tc.want, body)
			}
			last := reports[len(reports)-1]
			if !protocol.TamperReportKind(last.Kind) || last.OccurredAt.IsZero() ||
				!strings.Contains(last.Detail, "missing") {
				t.Errorf("report = %+v", last)
			}
			if !strings.Contains(r.out, "recorded as tamper") {
				t.Errorf("the removal output does not say it was recorded:\n%s", r.out)
			}
		})
	}
}

func TestMacOSPreinstallSkipsOtherVolumes(t *testing.T) {
	raw, err := os.ReadFile("macos/scripts/preinstall")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	// installer(8) passes the target volume as $3; the scripts must act only
	// on the running system.
	if !strings.Contains(s, `[ "${3:-/}" = / ] || exit 0`) {
		t.Error("macos preinstall does not skip a non-boot target volume")
	}
	post, err := os.ReadFile("unix/postinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(post), `if [ "${3:-/}" != / ]; then`) {
		t.Error("postinstall does not skip a non-boot target volume on macOS")
	}
	// The pkg, the one-line installer and the PPPC profile must agree on
	// where the binary lives.
	for _, f := range []string{"../scripts/build-macos-pkg.sh", "macos/scripts/preinstall", "macos/jamf/install-agent.sh", "macos/profiles/dssone-agent-pppc.mobileconfig"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "usr/local/bin/dssone-agent") {
			t.Errorf("%s does not use /usr/local/bin/dssone-agent", f)
		}
	}
}
