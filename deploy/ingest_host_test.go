package deploy

import (
	"encoding/json"
	"os"
	"os/exec"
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
