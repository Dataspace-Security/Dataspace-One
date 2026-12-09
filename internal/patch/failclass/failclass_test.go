package failclass

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		agent, detail string
		code          int
		want          Class
		retry         bool
	}{
		{"", "patch download: content does not match the signed ticket (possible tampering)", -1, Signature, false},
		{"", "dial tcp 10.0.0.1:443: connection refused", 0, Network, true},
		{"", "patch download stalled: no data for 2m0s (will resume)", 0, Network, true},
		{"", "wusa 0x80070070: not enough disk space to install the update", -2147024784, Disk, true},
		{"", "installer exit code 1602", 1602, UserCancelled, true},
		{"", "retry later: installer busy (another installation ...)", 1618, InstallerBusy, true},
		{"", "E: Could not get lock /var/lib/dpkg/lock-frontend", 100, InstallerBusy, true},
		{"", "dpkg: dependency problems prevent configuration of foo", 1, Dependency, false},
		{"", "wusa 0x800F0823: a newer servicing stack update (SSU) must be installed first", 0, Dependency, false},
		{"", "Windows must restart to finish an earlier update", -2147021879, RebootBlocked, true},
		{"", "installer exit code 1603 (0x00000643)", 1603, ExitCode, true},
		{"", "health_check_failed: service x not running", 0, HealthCheck, false},
		{"", "pre-install script exited 2", 2, PreScript, false},
		{"", "package pkg-1 is blocked", -1, Policy, false},
		{"", interrupted, 0, Interrupted, false},
		{"", "", 0, Unknown, true},
		{"disk", "anything", 0, Disk, true},
		{"made-up", "connection reset by peer", 0, Network, true},
	}
	for _, c := range cases {
		got := Classify(c.agent, c.detail, c.code)
		if got != c.want || got.Retryable() != c.retry {
			t.Errorf("Classify(%q, %q, %d) = %s (retry %v), want %s (retry %v)", c.agent, c.detail, c.code, got, got.Retryable(), c.want, c.retry)
		}
	}
	for _, c := range All {
		if !Valid(string(c)) || c.Label() == "" {
			t.Errorf("class %s not valid or unlabelled", c)
		}
	}
}

const interrupted = "the agent stopped while this install was running; the outcome is unknown and it was not retried automatically"
