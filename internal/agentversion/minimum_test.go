package agentversion

import "testing"

func TestEffectiveMinimumTakesTheNewer(t *testing.T) {
	for _, c := range []struct{ platform, tenant, want string }{
		{"", "", ""},
		{"1.4.0", "", "1.4.0"},
		{"", "1.5.0", "1.5.0"},
		{"1.4.0", "1.5.0", "1.5.0"},
		// A tenant cannot lower the platform's floor.
		{"1.4.0", "1.2.0", "1.4.0"},
	} {
		if got := EffectiveMinimum(c.platform, c.tenant); got != c.want {
			t.Errorf("EffectiveMinimum(%q, %q) = %q, want %q", c.platform, c.tenant, got, c.want)
		}
	}
}

func TestUnsupported(t *testing.T) {
	for _, c := range []struct {
		running, minimum string
		want             bool
	}{
		{"1.3.9", "1.4.0", true},
		{"v1.3.0", "1.4.0", true},
		{"1.4.0", "1.4.0", false},
		{"1.5.2", "1.4.0", false},
		{"1.4.0-rc1", "1.4.0", true}, // a pre-release of the minimum is before it
		{"0.0.0-abc123", "1.4.0", true},
		{"", "1.4.0", true}, // too old to say
		{"dev", "1.4.0", false},
		{"1.0.0", "", false},
	} {
		if got := Unsupported(c.running, c.minimum); got != c.want {
			t.Errorf("Unsupported(%q, %q) = %v, want %v", c.running, c.minimum, got, c.want)
		}
	}
}

func TestValidMinimum(t *testing.T) {
	for v, ok := range map[string]bool{"": true, "1.4.0": true, "v2.0.1": true, "1.4.0-rc1": false, "latest": false} {
		if err := ValidMinimum(v); (err == nil) != ok {
			t.Errorf("ValidMinimum(%q) = %v, want ok %v", v, err, ok)
		}
	}
	if err := SetPlatformMinimum("bad"); err == nil {
		t.Error("a bad platform minimum was accepted")
	}
	if err := SetPlatformMinimum("1.4.0"); err != nil || PlatformMinimum() != "1.4.0" {
		t.Fatalf("set: %v, %q", err, PlatformMinimum())
	}
	_ = SetPlatformMinimum("")
}
