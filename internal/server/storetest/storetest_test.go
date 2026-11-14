package storetest

import (
	"net/url"
	"testing"
)

// TestRoleURLUsesSingleSourcePassword pins the role-connection helper to the
// package-level RolePassword constant: every role URL this package builds must
// carry exactly that password, so the value is spelled in exactly one place in
// the Go tree (the "seed vs storetest" hazard of the literal drifting between
// the two). The shell-side mirror -- e2e/run.sh's ROLE_PASSWORD default -- is
// pinned to this same constant by e2e/cmd/seed's TestRolePasswordDrift.
func TestRoleURLUsesSingleSourcePassword(t *testing.T) {
	base := "postgres://postgres:postgres@127.0.0.1:5433/dlp"

	for _, role := range []string{"dlp_app", "dlp_system", "dlp_migrate"} {
		got, err := RoleURL(base, role)
		if err != nil {
			t.Fatalf("RoleURL(%q): %v", role, err)
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("RoleURL(%q) returned an unparseable url %q: %v", role, got, err)
		}
		if u.User == nil || u.User.Username() != role {
			t.Fatalf("RoleURL(%q) = %q, user = %v, want user %q", role, got, u.User, role)
		}
		pw, _ := u.User.Password()
		if pw != RolePassword {
			t.Fatalf("RoleURL(%q) password = %q, want the single source RolePassword (%q)",
				role, pw, RolePassword)
		}
	}
}
