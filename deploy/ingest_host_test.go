package deploy

import (
	"os"
	"strings"
	"testing"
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
