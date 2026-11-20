package deploy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// The ingest host's scripts are run by certbot and by an operator, not by a
// build, so nothing else would notice one losing its executable bit or the key
// permissions drifting from the user the container runs as.
func TestIngestHostScriptsAreExecutable(t *testing.T) {
	for _, name := range []string{"ingest-host/issue-cert.sh", "ingest-host/renew-hook.sh"} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&0o100 == 0 {
			t.Errorf("%s is not executable; certbot's hook and the operator both run it directly", name)
		}
	}
}

// The listener's private key is mounted into a container that runs as the
// uid the image sets. A key readable only by root there means the listener
// cannot start; a world-readable one is a key anyone on the host can lift.
func TestTheListenerKeyIsReadableByTheContainerUserAndNoOneElse(t *testing.T) {
	dockerfile := readRepoFile(t, "deploy", "temps", "Dockerfile")
	hook := readRepoFile(t, "deploy", "ingest-host", "renew-hook.sh")

	var uid string
	for _, line := range strings.Split(dockerfile, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "USER "); ok {
			uid, _, _ = strings.Cut(rest, ":")
		}
	}
	if uid == "" {
		t.Fatal("the image sets no USER; this test needs updating")
	}
	if !strings.Contains(hook, "-m 0640 -o 0 -g "+uid+" ") {
		t.Errorf("renew-hook.sh does not install the key 0640 with group %s, the container's user", uid)
	}
	if strings.Contains(hook, "privkey.pem\" secrets/agent_key.pem") && strings.Contains(hook, "-m 0644 -o 0 -g 0 \"$live/privkey") {
		t.Error("the private key is installed world-readable")
	}
}

// The console reaches the database through a forwarder that follows the primary;
// the ingest host has no such forwarder, and the cluster's primary moves when it
// fails over. So the URL names every member and asks the driver for one that
// accepts writes. A single address would work today and fail, quietly, the day
// the primary changed: the service would be connected to a replica and every
// enrolment, heartbeat and event write would be refused.
//
// This renders the real manifest and parses the result with the driver the
// server uses, rather than checking the text, because a URL the driver reads
// differently from how it looks is exactly the failure.
func TestIngestHostFollowsTheDatabasePrimary(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("skipping: docker CLI not installed")
	}
	cmd := exec.Command("docker", "compose", "-f", "ingest-host/docker-compose.yml", "config", "--format", "json")
	cmd.Env = append(os.Environ(),
		"DSSONE_IMAGE=dssone:test", "DLP_AGENT_URL=https://agents.example",
		"DLP_BASE_URL=https://dlp.example", "DLP_SMTP_HOST=smtp.example",
		"DLP_SMTP_FROM=noreply@example", "DLP_SMTP_USERNAME=u", "DLP_SMTP_PASSWORD=p",
		// Percent-encoded, as the README asks for any password with a character
		// that means something in a URL.
		"DLP_APP_PASSWORD=app%2Fsec%40ret", "DLP_SYSTEM_PASSWORD=sys%3Asec%23ret",
		"DLP_DATABASE_HOSTS=10.201.0.5:6261,10.201.0.7:6262,10.201.0.8:6263")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("compose config: %v", err)
	}
	var cfg struct {
		Services map[string]struct {
			Environment map[string]string `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	env := cfg.Services["ingest"].Environment
	for key, want := range map[string]struct{ user, password string }{
		"DLP_DATABASE_URL":        {"dlp_app", "app/sec@ret"},
		"DLP_SYSTEM_DATABASE_URL": {"dlp_system", "sys:sec#ret"},
	} {
		c, err := pgconn.ParseConfig(env[key])
		if err != nil {
			t.Fatalf("%s does not parse: %v", key, err)
		}
		if c.User != want.user || c.Password != want.password {
			t.Errorf("%s user/password = %q/%q, want %q/%q: a percent-encoded password must reach the driver decoded",
				key, c.User, c.Password, want.user, want.password)
		}
		hosts := []string{c.Host + ":" + itoa(c.Port)}
		for _, f := range c.Fallbacks {
			hosts = append(hosts, f.Host+":"+itoa(f.Port))
		}
		if got := strings.Join(hosts, ","); got != "10.201.0.5:6261,10.201.0.7:6262,10.201.0.8:6263" {
			t.Errorf("%s hosts = %s, want all three cluster members in order", key, got)
		}
		if !strings.Contains(env[key], "target_session_attrs=read-write") {
			t.Errorf("%s does not ask for a writable member", key)
		}
		if c.Database != "dlp" {
			t.Errorf("%s database = %q, want dlp", key, c.Database)
		}
	}
}

func itoa(p uint16) string { return strconv.Itoa(int(p)) }

// issueCert runs issue-cert.sh from a scratch copy, with a certbot that only
// records how it was called and a renewal hook that does nothing, so the
// script's own decisions are what is tested. With token set, the Cloudflare
// token file exists with the given mode; without it, there is no file.
func issueCert(t *testing.T, token bool, mode os.FileMode) (output, certbotArgs string, err error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the ingest host is a Linux machine")
	}
	bash, lookErr := exec.LookPath("bash")
	if lookErr != nil {
		t.Skip("no bash")
	}
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) {
		t.Helper()
		if werr := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); werr != nil {
			t.Fatal(werr)
		}
	}
	write("issue-cert.sh", readRepoFile(t, "deploy", "ingest-host", "issue-cert.sh"), 0o755)
	write("renew-hook.sh", "#!/usr/bin/env bash\nexit 0\n", 0o755)
	bin := filepath.Join(dir, "bin")
	if merr := os.Mkdir(bin, 0o755); merr != nil {
		t.Fatal(merr)
	}
	argsFile := filepath.Join(dir, "certbot.args")
	write("bin/certbot", "#!/usr/bin/env bash\necho \"$@\" > '"+argsFile+"'\n", 0o755)
	if token {
		if merr := os.Mkdir(filepath.Join(dir, "secrets"), 0o700); merr != nil {
			t.Fatal(merr)
		}
		path := filepath.Join(dir, "secrets", "cloudflare.ini")
		write("secrets/cloudflare.ini", "dns_cloudflare_api_token = test\n", 0o600)
		if cerr := os.Chmod(path, mode); cerr != nil {
			t.Fatal(cerr)
		}
	}

	cmd := exec.Command(bash, filepath.Join(dir, "issue-cert.sh"), "oneagent.example.test", "ops@example.test")
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, runErr := cmd.CombinedOutput()
	args, _ := os.ReadFile(argsFile)
	return string(out), string(args), runErr
}

// The listener's certificate is checked with a DNS-01 challenge so that no
// inbound port is needed for it: Temps's own proxy may hold 80 and 443 on the
// machine this runs on, and nothing here should have to ask it to let go.
func TestTheCertificateCheckUsesNoInboundPort(t *testing.T) {
	out, args, err := issueCert(t, true, 0o600)
	if err != nil {
		t.Fatalf("issue-cert.sh failed: %v\n%s", err, out)
	}
	for _, want := range []string{"--dns-cloudflare", "--dns-cloudflare-credentials", "-d oneagent.example.test"} {
		if !strings.Contains(args, want) {
			t.Errorf("certbot was called without %q: %s", want, args)
		}
	}
	for _, port := range []string{"--standalone", "--http-01-port", "--preferred-challenges http"} {
		if strings.Contains(args, port) {
			t.Errorf("certbot was asked for an HTTP challenge (%q), which needs port 80: %s", port, args)
		}
	}
}

func TestTheCertificateScriptNeedsTheTokenAndKeepsItPrivate(t *testing.T) {
	out, args, err := issueCert(t, false, 0)
	if err == nil || !strings.Contains(out, "cloudflare.ini") {
		t.Errorf("without the token file: err = %v, output %q; want a refusal that names it", err, out)
	}
	if args != "" {
		t.Errorf("certbot ran without a token: %s", args)
	}

	out, args, err = issueCert(t, true, 0o644)
	if err == nil || !strings.Contains(out, "chmod 600") {
		t.Errorf("with a world-readable token: err = %v, output %q; want a refusal", err, out)
	}
	if args != "" {
		t.Errorf("certbot ran with a token anyone on the host can read: %s", args)
	}
}

// Behind a Temps TLS route on the same machine the listener must be reachable
// only through that route, so its published address has to be settable to
// loopback; and by default it stays on every interface, for a host devices reach
// directly. The metrics port, which has no authentication, is always loopback.
func TestTheListenerCanBePublishedOnLoopbackOnly(t *testing.T) {
	compose := readRepoFile(t, "deploy", "ingest-host", "docker-compose.yml")
	if !strings.Contains(compose, `"${DLP_AGENT_BIND:-0.0.0.0}:${DLP_AGENT_PORT:-9443}:8443"`) {
		t.Error("the listener's published port cannot be bound to an address; behind a Temps route it would be open to the internet")
	}
	if !strings.Contains(compose, `"127.0.0.1:9100:9100"`) {
		t.Error("the unauthenticated metrics port is no longer loopback only")
	}
}
