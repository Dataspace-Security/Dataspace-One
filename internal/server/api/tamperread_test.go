package api_test

import (
	"net/http"
	"testing"
)

// Tamper state -- which machines have had their protection attacked, and
// when a code was used -- is for the roles that act on it or audit it, as
// the Security controls page already is. Signed in is not enough.
func TestTamperStateIsReadByOwnersAdminsAndAuditorsOnly(t *testing.T) {
	f := newFixture(t)
	device := f.firstDevice(t).String()
	for _, path := range []string{"/api/v1/security/tamper", "/api/v1/devices/" + device + "/tamper"} {
		for token, want := range map[string]int{
			"token-a":         http.StatusOK, // admin
			"token-a-auditor": http.StatusOK,
			"token-a-analyst": http.StatusForbidden,
		} {
			if rec := f.do(t, http.MethodGet, path, token); rec.Code != want {
				t.Errorf("%s as %s = %d, want %d (%s)", path, token, rec.Code, want, rec.Body)
			}
		}
	}
	owner := f.sessionFor(t, f.owner(t))
	for _, path := range []string{"/api/v1/security/tamper", "/api/v1/devices/" + device + "/tamper"} {
		if rec := f.idReq(t, http.MethodGet, path, owner, nil, nil); rec.Code != http.StatusOK {
			t.Errorf("%s as owner = %d", path, rec.Code)
		}
	}
}
