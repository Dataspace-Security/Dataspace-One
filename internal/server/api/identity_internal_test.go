package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

func TestNormalizeAllowlist(t *testing.T) {
	got, err := normalizeAllowlist([]string{" 10.1.2.3/8 ", "203.0.113.7", "", "10.0.0.0/8", "2001:db8::1", "::ffff:198.51.100.4"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "203.0.113.7/32", "2001:db8::1/128", "198.51.100.4/32"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, bad := range [][]string{{"not-an-ip"}, {"10.0.0.0/33"}, {"0.0.0.0/0"}, {"::/0"}} {
		if _, err := normalizeAllowlist(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	many := make([]string, maxAllowlistEntries+1)
	for i := range many {
		many[i] = "10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250)
	}
	if _, err := normalizeAllowlist(many); err == nil {
		t.Error("more entries than the table allows were accepted")
	}
}

func TestIPAllowed(t *testing.T) {
	list := []string{"10.0.0.0/8", "2001:db8::/32", "203.0.113.7/32"}
	for ip, want := range map[string]bool{
		"10.9.8.7": true, "203.0.113.7": true, "203.0.113.8": false, "2001:db8::5": true,
		"[2001:db8::5]": true, "::ffff:10.1.1.1": true, "192.0.2.1": false, "garbage": false, "": false,
	} {
		if got := ipAllowed(list, ip); got != want {
			t.Errorf("ipAllowed(%q) = %v, want %v", ip, got, want)
		}
	}
	if !ipAllowed(nil, "anything") {
		t.Error("an empty list must allow everyone")
	}
}

func TestAllowListWidened(t *testing.T) {
	office := []string{"198.51.100.0/24", "203.0.113.7/32"}
	for name, c := range map[string]struct {
		before, next []string
		want         bool
	}{
		"empty to a list narrows":                    {nil, office, false},
		"empty stays empty":                          {[]string{}, []string{}, false},
		"clearing a list widens":                     {office, []string{}, true},
		"removing an entry narrows":                  {office, office[:1], false},
		"a sub-range narrows":                        {office, []string{"198.51.100.0/25"}, false},
		"the same list, reordered":                   {office, []string{"203.0.113.7/32", "198.51.100.0/24"}, false},
		"adding an entry widens":                     {office, append([]string{"192.0.2.0/24"}, office...), true},
		"a wider range widens":                       {office, []string{"198.51.0.0/16"}, true},
		"an IPv6 entry over IPv4 widens":             {office, []string{"2001:db8::/32"}, true},
		"splitting a range in two":                   {[]string{"198.51.100.0/24"}, []string{"198.51.100.0/25", "198.51.100.128/25"}, false},
		"a range rebuilt from its halves (cautious)": {[]string{"198.51.100.0/25", "198.51.100.128/25"}, []string{"198.51.100.0/24"}, true},
	} {
		if got := allowListWidened(c.before, c.next); got != c.want {
			t.Errorf("%s: allowListWidened(%v, %v) = %v, want %v", name, c.before, c.next, got, c.want)
		}
	}
}

func TestSignInWeakened(t *testing.T) {
	base := store.IdentitySettings{MFARequired: store.MFAPolicyAdmins, AcceptIdPMFA: false,
		IdleTimeoutMinutes: 30, IPAllowlist: []string{"198.51.100.0/24"}}
	for name, c := range map[string]struct {
		change func(*store.IdentitySettings)
		want   bool
	}{
		"nothing":                  {func(*store.IdentitySettings) {}, false},
		"mfa admins -> off":        {func(s *store.IdentitySettings) { s.MFARequired = store.MFAPolicyOff }, true},
		"mfa admins -> all":        {func(s *store.IdentitySettings) { s.MFARequired = store.MFAPolicyAll }, false},
		"accept IdP MFA turned on": {func(s *store.IdentitySettings) { s.AcceptIdPMFA = true }, true},
		"allow-list cleared":       {func(s *store.IdentitySettings) { s.IPAllowlist = nil }, true},
		"allow-list narrowed":      {func(s *store.IdentitySettings) { s.IPAllowlist = []string{"198.51.100.0/26"} }, false},
		"idle timeout lengthened":  {func(s *store.IdentitySettings) { s.IdleTimeoutMinutes = 1440 }, true},
		"idle timeout shortened":   {func(s *store.IdentitySettings) { s.IdleTimeoutMinutes = 10 }, false},
	} {
		next := base
		next.IPAllowlist = append([]string(nil), base.IPAllowlist...)
		c.change(&next)
		if got := signInWeakened(base, next); got != c.want {
			t.Errorf("%s: signInWeakened = %v, want %v", name, got, c.want)
		}
	}
	all := base
	all.MFARequired = store.MFAPolicyAll
	off := base
	off.MFARequired = store.MFAPolicyOff
	if !signInWeakened(all, off) {
		t.Error("mfa all -> off is not a weakening")
	}
}

func TestMFAExempt(t *testing.T) {
	for _, c := range []struct {
		method, path string
		want         bool
	}{
		{http.MethodGet, "/api/v1/session", true},
		{http.MethodDelete, "/api/v1/session", true},
		{http.MethodPost, "/api/v1/session", false},
		{http.MethodPost, "/api/v1/me/mfa/verify", true},
		{http.MethodPost, "/api/v1/me/mfa/totp/enroll", true},
		{http.MethodPost, "/api/v1/me/passkeys/register/begin", true},
		{http.MethodDelete, "/api/v1/me/passkeys/abc", false},
		{http.MethodGet, "/api/v1/me/mfafoo", false},
		{http.MethodGet, "/api/v1/summary", false},
		{http.MethodGet, "/api/v1/account", true},
		{http.MethodPost, "/api/v1/account/suspend", false},
	} {
		if got := mfaExempt(c.method, c.path); got != c.want {
			t.Errorf("mfaExempt(%s %s) = %v, want %v", c.method, c.path, got, c.want)
		}
	}
}

func TestStepUpReasonAndFreshness(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set(StepUpReasonHeader, url.QueryEscape("  Rotating after the laptop theft — ticket 4411  "))
	if got := stepUpReason(r); got != "Rotating after the laptop theft — ticket 4411" {
		t.Errorf("reason = %q", got)
	}
	r.Header.Set(StepUpReasonHeader, url.QueryEscape("line one\nline two"))
	if got := stepUpReason(r); got != "" {
		t.Errorf("a reason with a newline was accepted: %q", got)
	}

	now := time.Now()
	at := func(d time.Duration) tenancy.Principal { t := now.Add(d); return tenancy.Principal{MFAAt: &t} }
	if !stepUpFresh(at(-4*time.Minute), now) || stepUpFresh(at(-6*time.Minute), now) || stepUpFresh(tenancy.Principal{}, now) {
		t.Error("freshness window is not five minutes")
	}
	if stepUpFresh(at(10*time.Minute), now) {
		t.Error("a proof from the future counts")
	}
	if u := stepUpUntil(at(-time.Minute), now); u == nil || !u.Equal(now.Add(4*time.Minute)) {
		t.Errorf("until = %v", u)
	}
}
