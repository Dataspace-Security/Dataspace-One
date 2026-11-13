package api

import "testing"

// H6: the OIDC auto-provisioning default role used to reach the database
// through handlePutOIDCConfig with no validation at all -- only the 0007
// migration's CHECK constraint stood in the way, and the handler is the only
// boundary an admin-controlled value crosses. validateOIDCConfigSettings is
// the guard: unknown role values are rejected, and the owner role is
// owner-only, so an admin cannot use provisioned logins to manufacture
// owner accounts (the standing escalation past the owner-lock rule).
func TestValidateOIDCConfigSettings(t *testing.T) {
	for _, tc := range []struct {
		name       string
		callerRole string
		cfg        oidcConfigRequest
		wantErr    bool
	}{
		{"admin may not provision owners", "admin", oidcConfigRequest{DefaultRole: "owner"}, true},
		{"owner may set the owner default", "owner", oidcConfigRequest{DefaultRole: "owner"}, false},
		{"admin may set admin default", "admin", oidcConfigRequest{DefaultRole: "admin"}, false},
		{"analyst is a known role", "admin", oidcConfigRequest{DefaultRole: "analyst"}, false},
		{"unknown role rejected", "owner", oidcConfigRequest{DefaultRole: "superuser"}, true},
		{"empty default role is fine", "admin", oidcConfigRequest{DefaultRole: ""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOIDCConfigSettings(tc.callerRole, tc.cfg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateOIDCConfigSettings(%q, role=%q) error = %v, wantErr %v",
					tc.callerRole, tc.cfg.DefaultRole, err, tc.wantErr)
			}
		})
	}
}
