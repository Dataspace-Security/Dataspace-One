package agentversion

import "testing"

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.2.3", "1.2.3", 0, true},
		{"1.2.3", "1.2.4", -1, true},
		{"1.10.0", "1.9.9", 1, true},
		{"v1.2.3", "1.2.3", 0, true},
		{"1.2.3+abc", "1.2.3+def", 0, true},
		{"1.2.3", "1.2.3-rc.1", 1, true},
		{"1.2.3-rc.1", "1.2.3", -1, true},
		{"1.2.3-rc.1", "1.3.0-rc.1", -1, true},
		// The deploy workflow's builds: commit hashes have no order.
		{"0.0.0-abc1234", "0.0.0-def5678", 0, false},
		{"0.0.0-abc1234", "0.0.0-abc1234", 0, true},
		{"0.1.5", "0.0.0-abc1234", 1, true},
		{"banana", "1.0.0", 0, false},
		{"1.2", "1.2.0", 0, false},
		{"1.2.3-", "1.2.3", 0, false},
	} {
		got, ok := Compare(c.a, c.b)
		if got != c.want || ok != c.ok {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}

func TestOlder(t *testing.T) {
	if !Older("1.0.0", "1.0.1") || Older("1.0.1", "1.0.0") {
		t.Error("Older does not follow Compare")
	}
	if Older("0.0.0-aaa", "0.0.0-bbb") || Older("0.0.0-bbb", "0.0.0-aaa") {
		t.Error("two commit builds must not count as older in either direction")
	}
}

func TestFileName(t *testing.T) {
	if got := FileName("windows", "amd64"); got != "dssone-agent-windows-amd64.exe" {
		t.Errorf("windows = %q", got)
	}
	if got := FileName("darwin", "arm64"); got != "dssone-agent-darwin-arm64" {
		t.Errorf("darwin = %q", got)
	}
}

func TestValidName(t *testing.T) {
	for _, ok := range []string{"1.2.3", "0.0.0-abc1234", "v2.0.0+build.5", "0.1.42"} {
		if !ValidName(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "../etc", "1.2.3/x", "-1", "a b", ".1"} {
		if ValidName(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}
