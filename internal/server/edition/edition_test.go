package edition

import "testing"

func TestResolve(t *testing.T) {
	cases := []struct {
		name              string
		tenancy           string
		licenceConfigured bool
		patchConfigured   bool
		wantMode          string
		wantSource        string
		wantPatch         bool
	}{
		{"multi no licence patch off", "multi", false, false, "saas", "catalogue", false},
		{"multi no licence patch on", "multi", false, true, "saas", "catalogue", true},
		{"multi with licence still catalogue", "multi", true, false, "saas", "catalogue", false},
		{"single with licence", "single", true, false, "private", "licence", false},
		{"single with licence patch on", "single", true, true, "private", "licence", true},
		{"single no licence still classifies", "single", false, false, "private", "catalogue", false},
		{"single no licence patch on", "single", false, true, "private", "catalogue", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Resolve(tc.tenancy, tc.licenceConfigured, tc.patchConfigured)
			if got.Mode != tc.wantMode {
				t.Errorf("Mode = %q, want %q", got.Mode, tc.wantMode)
			}
			if got.EntitlementSource != tc.wantSource {
				t.Errorf("EntitlementSource = %q, want %q", got.EntitlementSource, tc.wantSource)
			}
			if got.PatchEnabled != tc.wantPatch {
				t.Errorf("PatchEnabled = %v, want %v", got.PatchEnabled, tc.wantPatch)
			}
		})
	}
}

func TestLogArgs(t *testing.T) {
	e := Resolve("single", true, true)
	args := e.LogArgs()
	if len(args) != 6 {
		t.Fatalf("LogArgs len = %d, want 6", len(args))
	}
	want := map[string]any{
		"mode":               "private",
		"entitlement_source": "licence",
		"patch_enabled":      true,
	}
	for i := 0; i < len(args); i += 2 {
		key, ok := args[i].(string)
		if !ok {
			t.Fatalf("arg %d is not a string key: %v", i, args[i])
		}
		if args[i+1] != want[key] {
			t.Errorf("%s = %v, want %v", key, args[i+1], want[key])
		}
	}
}
