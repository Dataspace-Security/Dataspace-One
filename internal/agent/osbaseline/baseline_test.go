package osbaseline

import (
	"context"
	"errors"
	"os"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/baseline"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// fakeHost is a scripted machine: programs answer from a table keyed by
// the command line, PowerShell from a table keyed by the script, files live
// in a map. Every call is recorded.
type fakeHost struct {
	os     string
	tools  map[string]bool
	cmds   map[string]func() (string, int)
	ps     map[string]func(env []string) (string, error)
	files  map[string]string
	calls  []string
	psEnvs [][]string
}

func newHost(os string, tools ...string) *fakeHost {
	h := &fakeHost{os: os, tools: map[string]bool{}, cmds: map[string]func() (string, int){},
		ps: map[string]func([]string) (string, error){}, files: map[string]string{}}
	for _, t := range tools {
		h.tools[t] = true
	}
	return h
}

func (h *fakeHost) OS() string { return h.os }
func (h *fakeHost) LookPath(n string) error {
	if h.tools[n] {
		return nil
	}
	return errors.New("not found")
}
func (h *fakeHost) Run(_ context.Context, name string, args ...string) ([]byte, int, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	h.calls = append(h.calls, line)
	f, ok := h.cmds[line]
	if !ok {
		return nil, 127, errors.New("unexpected: " + line)
	}
	out, code := f()
	if code != 0 {
		return []byte(out), code, errors.New("exit status")
	}
	return []byte(out), 0, nil
}
func (h *fakeHost) PowerShell(_ context.Context, script string, env ...string) ([]byte, error) {
	h.calls = append(h.calls, "ps:"+script)
	h.psEnvs = append(h.psEnvs, env)
	f, ok := h.ps[script]
	if !ok {
		return nil, errors.New("unexpected script")
	}
	out, err := f(env)
	return []byte(out), err
}
func (h *fakeHost) ReadFile(p string) ([]byte, error) {
	if s, ok := h.files[p]; ok {
		return []byte(s), nil
	}
	return nil, os.ErrNotExist
}
func (h *fakeHost) WriteFile(p string, d []byte) error { h.files[p] = string(d); return nil }
func (h *fakeHost) Remove(p string) error              { delete(h.files, p); return nil }
func (h *fakeHost) Glob(pattern string) ([]string, error) {
	var out []string
	for p := range h.files {
		if ok, _ := path.Match(pattern, p); ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

func envValue(env []string, k string) string {
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, k+"="); ok {
			return v
		}
	}
	return ""
}

func statusOf(rs []protocol.BaselineResult, id string) protocol.BaselineResult {
	for _, r := range rs {
		if r.RuleID == id {
			return r
		}
	}
	return protocol.BaselineResult{}
}

func TestUnknownAndForeignRulesRunNothing(t *testing.T) {
	h := newHost("linux")
	e := New(h, t.TempDir())
	rs := e.Evaluate(context.Background(), []protocol.BaselineRule{{ID: "rm -rf /"}, {ID: "win.smbv1.disabled"}})
	if rs[0].Status != protocol.BaselineError || rs[1].Status != protocol.BaselineNotApplicable {
		t.Fatalf("results = %+v", rs)
	}
	if len(h.calls) != 0 {
		t.Fatalf("ran %v", h.calls)
	}
}

// linuxSSH is a host whose effective PermitRootLogin follows the drop-in.
func linuxSSH() *fakeHost {
	h := newHost("linux", "sshd", "systemctl")
	h.files["/etc/ssh/sshd_config"] = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
	h.cmds["sshd -T"] = func() (string, int) {
		if strings.Contains(h.files[sshDropIn], "PermitRootLogin no") {
			return "port 22\npermitrootlogin no\n", 0
		}
		return "port 22\npermitrootlogin yes\n", 0
	}
	h.cmds["sshd -t"] = func() (string, int) { return "", 0 }
	h.cmds["systemctl reload ssh"] = func() (string, int) { return "", 0 }
	return h
}

func TestSSHRootLoginRemediationAndRollback(t *testing.T) {
	h := linuxSSH()
	e := New(h, t.TempDir())
	ctx := context.Background()
	rules := []protocol.BaselineRule{{ID: "linux.ssh.root_login_disabled"}}
	if r := statusOf(e.Evaluate(ctx, rules), "linux.ssh.root_login_disabled"); r.Status != protocol.BaselineFail || r.Observed != "PermitRootLogin yes" {
		t.Fatalf("before = %+v", r)
	}
	res := e.Act(ctx, []protocol.BaselineOrder{{ID: "o1", RuleID: "linux.ssh.root_login_disabled", Action: protocol.BaselineRemediate}})
	if len(res) != 1 || res[0].State != protocol.BaselineOrderApplied || res[0].Previous != "yes" {
		t.Fatalf("remediate = %+v", res)
	}
	if r := statusOf(e.Evaluate(ctx, rules), "linux.ssh.root_login_disabled"); r.Status != protocol.BaselinePass {
		t.Fatalf("after = %+v", r)
	}
	// The same order listed again does not run again.
	n := len(h.calls)
	if res := e.Act(ctx, []protocol.BaselineOrder{{ID: "o1", RuleID: "linux.ssh.root_login_disabled", Action: protocol.BaselineRemediate}}); res[0].State != protocol.BaselineOrderApplied || len(h.calls) != n {
		t.Fatalf("repeat ran: %+v, calls %v", res, h.calls[n:])
	}
	// A restart keeps what was found, so the rollback still works.
	e2 := New(h, e.dir)
	res = e2.Act(ctx, []protocol.BaselineOrder{{ID: "o2", RuleID: "linux.ssh.root_login_disabled", Action: protocol.BaselineRollback}})
	if res[0].State != protocol.BaselineOrderRolledBack || res[0].Previous != "yes" {
		t.Fatalf("rollback = %+v", res)
	}
	if _, ok := h.files[sshDropIn]; ok {
		t.Fatal("drop-in left behind")
	}
	// Nothing left to roll back.
	if res := e2.Act(ctx, []protocol.BaselineOrder{{ID: "o3", RuleID: "linux.ssh.root_login_disabled", Action: protocol.BaselineRollback}}); res[0].State != protocol.BaselineOrderNotPossible {
		t.Fatalf("second rollback = %+v", res)
	}
}

func TestSSHRemediationRefusesWithoutDropInDirectory(t *testing.T) {
	h := linuxSSH()
	h.files["/etc/ssh/sshd_config"] = "PermitRootLogin yes\n"
	res := New(h, t.TempDir()).Act(context.Background(), []protocol.BaselineOrder{{ID: "o1", RuleID: "linux.ssh.root_login_disabled", Action: protocol.BaselineRemediate}})
	if res[0].State != protocol.BaselineOrderFailed || len(h.files) != 1 {
		t.Fatalf("result = %+v files %v", res, h.files)
	}
}

// A remediation is applied only when the rule passes when read again.
func TestRemediationThatDoesNotTakeIsAFailure(t *testing.T) {
	h := linuxSSH()
	h.cmds["sshd -T"] = func() (string, int) { return "permitrootlogin yes\n", 0 } // something else wins
	res := New(h, t.TempDir()).Act(context.Background(), []protocol.BaselineOrder{{ID: "o1", RuleID: "linux.ssh.root_login_disabled", Action: protocol.BaselineRemediate}})
	if res[0].State != protocol.BaselineOrderFailed || !strings.Contains(res[0].Detail, "still fails") {
		t.Fatalf("result = %+v", res)
	}
}

func TestReportOnlyRulesHaveNoRemediation(t *testing.T) {
	h := newHost("linux", "findmnt", "lsblk")
	h.cmds["findmnt -no SOURCE /"] = func() (string, int) { return "/dev/mapper/root\n", 0 }
	h.cmds["lsblk -s -n -o TYPE /dev/mapper/root"] = func() (string, int) { return "crypt\npart\ndisk\n", 0 }
	e := New(h, t.TempDir())
	if r := e.Evaluate(context.Background(), []protocol.BaselineRule{{ID: "linux.disk.encryption"}})[0]; r.Status != protocol.BaselinePass {
		t.Fatalf("encryption = %+v", r)
	}
	res := e.Act(context.Background(), []protocol.BaselineOrder{{ID: "o1", RuleID: "linux.disk.encryption", Action: protocol.BaselineRemediate}})
	if res[0].State != protocol.BaselineOrderNotPossible {
		t.Fatalf("remediate = %+v", res)
	}
}

func TestPwqualityMinlenDropIn(t *testing.T) {
	h := newHost("linux")
	h.files["/etc/security/pwquality.conf"] = "# minlen = 9\nminlen = 8\n"
	e := New(h, t.TempDir())
	ctx := context.Background()
	rules := []protocol.BaselineRule{{ID: "linux.password.min_length", Value: 14}}
	if r := e.Evaluate(ctx, rules)[0]; r.Status != protocol.BaselineFail || r.Observed != "minlen 8" {
		t.Fatalf("before = %+v", r)
	}
	res := e.Act(ctx, []protocol.BaselineOrder{{ID: "o1", RuleID: "linux.password.min_length", Action: protocol.BaselineRemediate, Value: 14}})
	if res[0].State != protocol.BaselineOrderApplied || res[0].Previous != "8" {
		t.Fatalf("remediate = %+v", res)
	}
	if r := e.Evaluate(ctx, rules)[0]; r.Status != protocol.BaselinePass {
		t.Fatalf("after = %+v", r)
	}
	if res := e.Act(ctx, []protocol.BaselineOrder{{ID: "o2", RuleID: "linux.password.min_length", Action: protocol.BaselineRollback}}); res[0].State != protocol.BaselineOrderRolledBack {
		t.Fatalf("rollback = %+v", res)
	}
	if r := e.Evaluate(ctx, rules)[0]; r.Status != protocol.BaselineFail {
		t.Fatalf("after rollback = %+v", r)
	}
	// No pam_pwquality: the rule does not apply.
	if r := New(newHost("linux"), t.TempDir()).Evaluate(ctx, rules)[0]; r.Status != protocol.BaselineNotApplicable {
		t.Fatalf("no pwquality = %+v", r)
	}
}

func TestWindowsSMB1AndRegistryValuesTravelInTheEnvironment(t *testing.T) {
	h := newHost("windows")
	smb := "True"
	h.ps[`[string](Get-SmbServerConfiguration).EnableSMB1Protocol`] = func([]string) (string, error) { return smb, nil }
	h.ps[`Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false`] = func([]string) (string, error) { smb = "False"; return "", nil }
	reg := map[string]string{}
	h.ps[psRegGet] = func(env []string) (string, error) { return reg[envValue(env, "DSS_NAME")], nil }
	h.ps[psRegSet] = func(env []string) (string, error) {
		reg[envValue(env, "DSS_NAME")] = envValue(env, "DSS_VALUE")
		return "", nil
	}
	h.ps[psRegDel] = func(env []string) (string, error) { delete(reg, envValue(env, "DSS_NAME")); return "", nil }
	e := New(h, t.TempDir())
	ctx := context.Background()

	res := e.Act(ctx, []protocol.BaselineOrder{
		{ID: "a", RuleID: "win.smbv1.disabled", Action: protocol.BaselineRemediate},
		{ID: "b", RuleID: "win.screenlock.timeout", Action: protocol.BaselineRemediate, Value: 600},
	})
	if res[0].State != protocol.BaselineOrderApplied || res[0].Previous != "true" {
		t.Fatalf("smb1 = %+v", res[0])
	}
	if res[1].State != protocol.BaselineOrderApplied || res[1].Previous != "unset" || reg["InactivityTimeoutSecs"] != "600" {
		t.Fatalf("screen lock = %+v reg %v", res[1], reg)
	}
	for _, env := range h.psEnvs {
		if k := envValue(env, "DSS_KEY"); k != "" && k != winSystemPolicy {
			t.Fatalf("unexpected registry key %q", k)
		}
	}
	// Rolling the screen lock back removes the value it found unset.
	if r := e.Act(ctx, []protocol.BaselineOrder{{ID: "c", RuleID: "win.screenlock.timeout", Action: protocol.BaselineRollback}}); r[0].State != protocol.BaselineOrderRolledBack {
		t.Fatalf("rollback = %+v", r)
	}
	if _, ok := reg["InactivityTimeoutSecs"]; ok {
		t.Fatal("rollback left the value")
	}
}

func TestWindowsPasswordLengthFromNetAccounts(t *testing.T) {
	h := newHost("windows")
	n := "0"
	h.cmds["net accounts"] = func() (string, int) {
		return "Force user logoff how long after time expires?:       Never\nMinimum password length:                              " + n + "\n", 0
	}
	h.cmds["net accounts /minpwlen:14"] = func() (string, int) { n = "14"; return "", 0 }
	res := New(h, t.TempDir()).Act(context.Background(), []protocol.BaselineOrder{{ID: "o", RuleID: "win.password.min_length", Action: protocol.BaselineRemediate}})
	if res[0].State != protocol.BaselineOrderApplied || res[0].Previous != "0" {
		t.Fatalf("result = %+v", res)
	}
}

func TestDoneOrdersAreForgottenOnceTheServerStopsListingThem(t *testing.T) {
	h := linuxSSH()
	e := New(h, t.TempDir())
	e.Act(context.Background(), []protocol.BaselineOrder{{ID: "o1", RuleID: "linux.ssh.root_login_disabled", Action: protocol.BaselineRemediate}})
	e.Act(context.Background(), nil)
	if len(e.state.Done) != 0 || e.state.Previous["linux.ssh.root_login_disabled"] != "yes" {
		t.Fatalf("state = %+v", e.state)
	}
}

// The agent implements exactly what the shared catalogue promises.
func TestEveryCatalogueCheckIsImplementedAsDeclared(t *testing.T) {
	for _, c := range baseline.Catalog() {
		r, ok := rules[c.ID]
		if !ok || r.check == nil {
			t.Errorf("%s: no check", c.ID)
			continue
		}
		if c.Remediable != (r.remediate != nil) || c.RollBack != (r.rollback != nil) {
			t.Errorf("%s: catalogue says remediable %t rollback %t", c.ID, c.Remediable, c.RollBack)
		}
		if !c.Remediable && c.NoRemediation == "" {
			t.Errorf("%s: no reason given for having no remediation", c.ID)
		}
	}
	for id := range rules {
		if _, ok := baseline.Lookup(id); !ok {
			t.Errorf("%s: implemented but not in the catalogue", id)
		}
	}
	for _, os := range []string{baseline.Windows, baseline.Linux, baseline.MacOS} {
		if len(baseline.Level1(os)) < 3 {
			t.Errorf("%s: Level 1 set too small", os)
		}
	}
}
