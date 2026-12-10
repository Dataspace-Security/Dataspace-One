package githook

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// gitEnv is a git whose system configuration is a scratch file, and whose
// global configuration is empty, so a test changes nothing on the machine.
type gitEnv struct {
	t      *testing.T
	system string
	home   string
}

func newGitEnv(t *testing.T) *gitEnv {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	if runtime.GOOS == "windows" {
		t.Skip("the hook scripts are exercised with a POSIX sh")
	}
	dir := t.TempDir()
	g := &gitEnv{t: t, system: filepath.Join(dir, "gitconfig-system"), home: filepath.Join(dir, "home")}
	if err := os.MkdirAll(g.home, 0o755); err != nil {
		t.Fatal(err)
	}
	return g
}

func (g *gitEnv) env() []string {
	return append(os.Environ(),
		"GIT_CONFIG_SYSTEM="+g.system,
		"GIT_CONFIG_GLOBAL="+filepath.Join(g.home, ".gitconfig"),
		"HOME="+g.home,
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
	)
}

// run is git in dir, returning combined output.
func (g *gitEnv) run(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = g.env()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// git is the Options.Git this test's installs use.
func (g *gitEnv) git(args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Env = g.env()
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 && contains(args, "--get") {
		return "", errUnset
	}
	if err != nil {
		return "", errors.New(stderr.String())
	}
	return strings.TrimSpace(out.String()), nil
}

func (g *gitEnv) hooksPath() string {
	v, _ := g.git("config", "--system", "--get", "core.hooksPath")
	return v
}

func TestInstallIsIdempotentAndUninstallRestoresWhatWasThere(t *testing.T) {
	g := newGitEnv(t)
	dir := filepath.Join(t.TempDir(), "githooks")
	opt := Options{Dir: dir, HostPath: "/opt/dssone/dssone-browser-host", Git: g.git}

	// Nothing was set before.
	st, err := Install(opt)
	if err != nil || !st.Configured || g.hooksPath() != dir {
		t.Fatalf("install: %+v %v, hooksPath %q", st, err, g.hooksPath())
	}
	for _, name := range HookNames {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fi.Mode().Perm()&0o111 == 0 {
			t.Fatalf("hook %s: %v %v", name, fi, err)
		}
	}
	before, _ := os.ReadFile(g.system)
	if _, err := Install(opt); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(g.system); !bytes.Equal(before, after) {
		t.Errorf("a second install changed the configuration:\n%s\n%s", before, after)
	}
	if !Installed(dir) {
		t.Error("Installed = false")
	}
	if err := Uninstall(opt); err != nil {
		t.Fatal(err)
	}
	if v := g.hooksPath(); v != "" {
		t.Errorf("hooksPath after uninstall = %q", v)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("hooks directory left behind: %v", err)
	}

	// Somebody's hooks were there first: chained to, and put back.
	theirs := filepath.Join(t.TempDir(), "company-hooks")
	if _, err := g.git("config", "--system", "core.hooksPath", theirs); err != nil {
		t.Fatal(err)
	}
	st, err = Install(opt)
	if err != nil || st.Previous != theirs || g.hooksPath() != dir {
		t.Fatalf("install over theirs: %+v %v", st, err)
	}
	if err := Uninstall(opt); err != nil {
		t.Fatal(err)
	}
	if v := g.hooksPath(); v != theirs {
		t.Errorf("hooksPath after uninstall = %q, want %q", v, theirs)
	}
}

func TestWithoutGitTheHooksAreStillWritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "githooks")
	_, err := Install(Options{Dir: dir, HostPath: "/x", Git: func(...string) (string, error) { return "", ErrNoGit }})
	if !errors.Is(err, ErrNoGit) || !Installed(dir) {
		t.Errorf("err = %v, installed = %v", err, Installed(dir))
	}
}

// A real repository, pushing to a real remote, through the installed hooks,
// with the agent's host stood in for by a script that answers with the exit
// status it is told to.
func TestPushesGoThroughTheHookAndTheRepositorysOwnHooksStillRun(t *testing.T) {
	g := newGitEnv(t)
	work := t.TempDir()
	hooks := filepath.Join(work, "githooks")
	host := filepath.Join(work, "fake-host")
	verdict := filepath.Join(work, "verdict")
	seen := filepath.Join(work, "host-saw")
	writeExec(t, host, `#!/bin/sh
cat > "`+seen+`"
echo "$1 $2 $3" >> "`+seen+`"
exit $(cat "`+verdict+`")
`)

	if _, err := Install(Options{Dir: hooks, HostPath: host, Git: g.git}); err != nil {
		t.Fatal(err)
	}

	remote := filepath.Join(work, "remote.git")
	repo := filepath.Join(work, "repo")
	mustGit(t, g, work, "init", "--bare", "-q", remote)
	mustGit(t, g, work, "init", "-q", repo)
	mustGit(t, g, repo, "remote", "add", "origin", remote)

	// The repository's own hooks, which must keep running.
	ownPush := filepath.Join(work, "own-pre-push-ran")
	ownCommit := filepath.Join(work, "own-pre-commit-ran")
	writeExec(t, filepath.Join(repo, ".git", "hooks", "pre-push"), "#!/bin/sh\ncat > \""+ownPush+"\"\n")
	writeExec(t, filepath.Join(repo, ".git", "hooks", "pre-commit"), "#!/bin/sh\ntouch \""+ownCommit+"\"\n")

	if err := os.WriteFile(filepath.Join(repo, "config.env"), []byte("AWS_KEY=AKIAIOSFODNN7EXAMPLE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, g, repo, "add", ".")
	mustGit(t, g, repo, "commit", "-q", "-m", "add config")
	if _, err := os.Stat(ownCommit); err != nil {
		t.Fatal("the repository's own pre-commit hook did not run")
	}

	// Refused: the push fails and the repository's own hook is not reached.
	writeFile(t, verdict, "1")
	if out, err := g.run(repo, "push", "-q", "origin", "HEAD:refs/heads/main"); err == nil {
		t.Fatalf("a refused push went through: %s", out)
	}
	if _, err := os.Stat(ownPush); err == nil {
		t.Error("the repository's pre-push ran after a refusal")
	}
	saw, _ := os.ReadFile(seen)
	if !strings.Contains(string(saw), "refs/heads/main") || !strings.Contains(string(saw), "git-pre-push origin "+remote) {
		t.Errorf("the host saw %q", saw)
	}

	// Allowed: the push goes, and the repository's hook gets git's ref lines.
	writeFile(t, verdict, "0")
	if out, err := g.run(repo, "push", "-q", "origin", "HEAD:refs/heads/main"); err != nil {
		t.Fatalf("an allowed push failed: %v %s", err, out)
	}
	if got, err := os.ReadFile(ownPush); err != nil || !strings.Contains(string(got), "refs/heads/main") {
		t.Errorf("the repository's pre-push got %q (%v)", got, err)
	}

	// The host is gone (agent uninstalled, half an upgrade): fail open.
	if err := os.Remove(host); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, g, repo, "commit", "-q", "-am", "b", "--allow-empty")
	mustGit(t, g, repo, "add", "b.txt")
	mustGit(t, g, repo, "commit", "-q", "-m", "b2")
	if out, err := g.run(repo, "push", "-q", "origin", "HEAD:refs/heads/main"); err != nil {
		t.Fatalf("without the host the push failed: %v %s", err, out)
	}
	// A crashing host (status other than 1) is not a verdict either.
	writeExec(t, host, "#!/bin/sh\nexit 2\n")
	mustGit(t, g, repo, "commit", "-q", "--allow-empty", "-m", "c")
	if out, err := g.run(repo, "push", "-q", "origin", "HEAD:refs/heads/main"); err != nil {
		t.Fatalf("a crashing host blocked the push: %v %s", err, out)
	}
}

func mustGit(t *testing.T, g *gitEnv, dir string, args ...string) {
	t.Helper()
	if out, err := g.run(dir, args...); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func writeExec(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// --- The check itself ---------------------------------------------------------

const logOutput = `commit 1111111111111111111111111111111111111111
diff --git a/config.env b/config.env
index e69de29..d95f3ad 100644
--- a/config.env
+++ b/config.env
@@ -0,0 +1 @@
-OLD_SECRET=removed
+AWS_KEY=AKIAIOSFODNN7EXAMPLE
`

func fakeGit(out string) Git {
	return func(args ...string) (string, error) {
		if args[0] == "cat-file" {
			return "", nil
		}
		return out, nil
	}
}

func TestOnlyAddedLinesAreSent(t *testing.T) {
	text, truncated, refs := OutgoingDiff(fakeGit(logOutput), "origin", []RefUpdate{
		{"refs/heads/main", "2222222222222222222222222222222222222222", "refs/heads/main", "1111111111111111111111111111111111111111"},
		{"(delete)", zeroSHA, "refs/heads/old", "3333333333333333333333333333333333333333"},
	})
	if truncated || len(refs) != 1 || refs[0] != "refs/heads/main" {
		t.Errorf("truncated %v refs %v", truncated, refs)
	}
	if !strings.Contains(text, "AWS_KEY=AKIAIOSFODNN7EXAMPLE") || strings.Contains(text, "OLD_SECRET") || strings.Contains(text, "+++") {
		t.Errorf("diff = %q", text)
	}
}

func TestPrePushAnswersByVerdict(t *testing.T) {
	stdin := "refs/heads/main 2222222222222222222222222222222222222222 refs/heads/main " + zeroSHA + "\n"
	for name, c := range map[string]struct {
		first  browser.Response
		err    error
		reason string
		want   int
	}{
		"allowed":            {first: browser.Response{Allow: true, Reason: browser.ReasonAllowed}, want: 0},
		"warned":             {first: browser.Response{Allow: true, Reason: browser.ReasonWarn, Message: "careful"}, want: 0},
		"blocked":            {first: browser.Response{Allow: false, Reason: browser.ReasonPolicyDeny, Message: "No keys."}, want: 1},
		"no agent":           {err: errors.New("dial: no such file"), want: 0},
		"justify, answered":  {first: browser.Response{Allow: false, Reason: browser.ReasonJustify}, reason: "Rotating it today, ticket 123", want: 0},
		"justify, no answer": {first: browser.Response{Allow: false, Reason: browser.ReasonJustify}, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			var asked []browser.Request
			ask := func(r browser.Request) (browser.Response, error) {
				asked = append(asked, r)
				if r.Justification != "" {
					return browser.Response{ID: r.ID, Allow: true, Reason: browser.ReasonJustified}, nil
				}
				return c.first, c.err
			}
			var stderr bytes.Buffer
			got := PrePush("origin", "git@github.com:acme/app.git", strings.NewReader(stdin), &stderr,
				fakeGit(logOutput), ask, func(string) string { return c.reason })
			if got != c.want {
				t.Errorf("exit %d, want %d; stderr %s", got, c.want, stderr.String())
			}
			if len(asked) == 0 || asked[0].Kind != browser.KindCodePush || asked[0].RemoteURL != "git@github.com:acme/app.git" {
				t.Fatalf("asked %+v", asked)
			}
			raw, _ := base64.StdEncoding.DecodeString(asked[0].Content)
			if !strings.Contains(string(raw), "AKIAIOSFODNN7EXAMPLE") {
				t.Errorf("content %q", raw)
			}
			if c.reason != "" && (len(asked) != 2 || asked[1].ID != asked[0].ID || asked[1].Justification != c.reason) {
				t.Errorf("follow-up %+v", asked)
			}
			if c.want == 1 && !strings.Contains(stderr.String(), "DSS ONE:") {
				t.Errorf("a refusal said nothing: %q", stderr.String())
			}
		})
	}
}

// recordingDecider is the agent's decision as far as this test needs it:
// justify until answered, recording the answer.
type recordingDecider struct{ recorded []string }

func (d *recordingDecider) Evaluate(_ context.Context, obs collector.Observation) (browser.Result, error) {
	if obs.Justification != "" {
		d.recorded = append(d.recorded, obs.Channel+":"+obs.Justification)
	}
	return browser.Result{Verdict: policy.Justify, Applied: true}, nil
}

// The hook's two messages against the agent's real browser channel server:
// the justify prompt is held under the hook's id and answered by it.
func TestAJustifiedPushIsRecordedOnceByTheAgent(t *testing.T) {
	d := &recordingDecider{}
	srv := browser.New(browser.Options{Decider: d})
	ask := func(r browser.Request) (browser.Response, error) { return srv.Handle(context.Background(), r), nil }
	stdin := "refs/heads/main 2222222222222222222222222222222222222222 refs/heads/main " + zeroSHA + "\n"
	got := PrePush("origin", "https://github.com/acme/app.git", strings.NewReader(stdin), &bytes.Buffer{},
		fakeGit(logOutput), ask, func(string) string { return "Rotating it today, ticket 123" })
	if got != 0 {
		t.Fatalf("exit %d", got)
	}
	if len(d.recorded) != 1 || d.recorded[0] != "code_push:Rotating it today, ticket 123" {
		t.Errorf("recorded %v", d.recorded)
	}
}

func TestNothingToPushAsksNothing(t *testing.T) {
	called := false
	got := PrePush("origin", "x", strings.NewReader(""), &bytes.Buffer{}, fakeGit(""),
		func(browser.Request) (browser.Response, error) { called = true; return browser.Response{}, nil }, nil)
	if got != 0 || called {
		t.Errorf("exit %d, called %v", got, called)
	}
}

// The hooks directory is served only from a directory nobody else controls:
// a planted hook there would run on every git commit and push on the
// machine, so a symlink or a directory a foreign account created first is
// refused rather than used.
func TestInstallRefusesAHooksDirectoryItDoesNotOwn(t *testing.T) {
	// A symlink at the hooks path is refused, not followed.
	link := filepath.Join(t.TempDir(), "githooks")
	if err := os.Symlink("/etc", link); err != nil {
		t.Skipf("cannot plant a symlink: %v", err)
	}
	_, err := Install(Options{Dir: link, HostPath: "/x", Git: func(...string) (string, error) { return "", ErrNoGit }})
	if err == nil {
		t.Error("Install accepted a symlink as the hooks directory")
	}

	// A directory another account created first is refused. Chowning to a
	// uid that is not ours needs root; without it there is nothing to test.
	if os.Geteuid() != 0 {
		t.Skip("refusing a foreign-owner hooks directory is proven by chowning it, which needs root")
	}
	dir := filepath.Join(t.TempDir(), "githooks")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, cherr := exec.Command("chown", "4294", dir).CombinedOutput(); cherr != nil {
		t.Skipf("cannot hand the directory to another uid: %v: %s", cherr, out)
	}
	_, err = Install(Options{Dir: dir, HostPath: "/x", Git: func(...string) (string, error) { return "", ErrNoGit }})
	if err == nil {
		t.Error("Install accepted a hooks directory owned by another account")
	}
}

// The agent writes the system git config as root under a tight umask; a 0600
// /etc/gitconfig breaks git for every other user. It is made readable again.
func TestSystemConfigIsKeptReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	cfg := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(cfg, []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keepSystemConfigReadable(func(args ...string) (string, error) {
		return "file:" + cfg + "\t/usr/local/lib/dssone/githooks", nil
	})
	info, err := os.Stat(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o644 {
		t.Fatalf("mode = %o, want 0644", got)
	}
}
