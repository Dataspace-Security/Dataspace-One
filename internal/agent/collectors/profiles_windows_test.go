//go:build windows

package collectors

import (
	"os"
	"strings"
	"testing"
)

// DLP-1: the registry's profile list includes the signed-in user's profile,
// and service and template profiles are left out.
func TestRegistryProfilesIncludeThisUser(t *testing.T) {
	home := os.Getenv("USERPROFILE")
	if home == "" {
		t.Skip("no USERPROFILE")
	}
	found := false
	for _, p := range registryProfiles() {
		if strings.EqualFold(p, home) {
			found = true
		}
		if isServiceHome(p) {
			t.Errorf("service profile listed: %s", p)
		}
	}
	if !found {
		t.Fatalf("%s not in %v", home, registryProfiles())
	}
}

func TestTemplateAndServiceProfilesAreSkipped(t *testing.T) {
	for _, n := range []string{"Default", "Public", "All Users"} {
		if !skipProfileName(n) {
			t.Errorf("%s not skipped", n)
		}
	}
	if !isServiceHome(`C:\Windows\System32\config\systemprofile`) || !isServiceHome(`C:\Windows\ServiceProfiles\LocalService`) {
		t.Error("service profile not recognised")
	}
}
