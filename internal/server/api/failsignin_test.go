package api

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// failSignIn's redirect carries the message as one query parameter, encoded
// exactly as the hand-rolled escaper it replaced did (unreserved characters
// as is, space as '+', everything else percent-encoded UTF-8), and it
// round-trips through a URL parser.
func TestFailSignInEncodesTheMessage(t *testing.T) {
	s := &Server{log: slog.New(slog.DiscardHandler)}
	for msg, want := range map[string]string{
		"Too many sign-in attempts. Please wait.": "/?sso_error=Too+many+sign-in+attempts.+Please+wait.",
		"a&b=c?d#e/f~g_h":                         "/?sso_error=a%26b%3Dc%3Fd%23e%2Ff~g_h",
		"ünïcode – dash":                          "/?sso_error=%C3%BCn%C3%AFcode+%E2%80%93+dash",
	} {
		rec := httptest.NewRecorder()
		s.failSignIn(rec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback", nil), msg)
		loc := rec.Header().Get("Location")
		if rec.Code != http.StatusFound || loc != want {
			t.Errorf("message %q: %d %q, want %q", msg, rec.Code, loc, want)
			continue
		}
		u, err := url.Parse(loc)
		if err != nil || u.Query().Get("sso_error") != msg {
			t.Errorf("message %q did not round-trip: %v %q", msg, err, u.Query().Get("sso_error"))
		}
	}
}
