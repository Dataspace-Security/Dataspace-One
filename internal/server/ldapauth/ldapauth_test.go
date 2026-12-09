package ldapauth_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/ldapauth"
	"github.com/dataspace-security/dssone/internal/server/ldapauth/ldaptest"
)

var asha = ldaptest.Person{
	DN:  "CN=Asha Rao,OU=Finance,DC=corp,DC=example",
	UPN: "asha@corp.example", SAM: "arao", Mail: "Asha.Rao@corp.example",
	Name: "Asha Rao", Department: "Finance", Password: "correct horse",
	MemberOf: []string{"CN=DLP Analysts,OU=Groups,DC=corp,DC=example"},
	Nested:   []string{"CN=Security Leads,OU=Groups,DC=corp,DC=example"},
}

func config(s *ldaptest.Server) ldapauth.Config {
	return ldapauth.Config{
		URL: s.URL, CAPEM: s.CAPEM, BindDN: s.ServiceDN, BindPassword: s.ServicePassword,
		BaseDN: "DC=corp,DC=example", LoginAttributes: []string{"upn", "sam", "mail"},
		DepartmentAttribute: "department",
	}
}

func TestSearchThenBindSignsInByUPNSamAndMail(t *testing.T) {
	s := ldaptest.Start(t, asha)
	a := &ldapauth.Authenticator{}
	for _, typed := range []string{"asha@corp.example", "arao", `CORP\arao`, "asha.rao@corp.example"} {
		id, err := a.Authenticate(context.Background(), config(s), typed, "correct horse")
		if err != nil {
			t.Fatalf("%s: %v", typed, err)
		}
		if id.Email != "asha.rao@corp.example" || id.Department != "Finance" || id.Name != "Asha Rao" {
			t.Errorf("%s: identity = %+v", typed, id)
		}
		if !slices.Contains(id.Groups, "dlp analysts") || !slices.Contains(id.Groups, "security leads") {
			t.Errorf("%s: groups = %v (want direct and nested, by CN)", typed, id.Groups)
		}
	}
	// The verdict was the directory's: it saw a bind as the person's DN.
	if !slices.Contains(s.Binds(), asha.DN) {
		t.Errorf("binds = %v, want one as %s", s.Binds(), asha.DN)
	}
}

func TestWrongPasswordUnknownPersonAndEmptyPasswordAreOneError(t *testing.T) {
	s := ldaptest.Start(t, asha)
	a := &ldapauth.Authenticator{}
	for name, c := range map[string][2]string{
		"wrong password": {"arao", "wrong"},
		"unknown person": {"nobody", "correct horse"},
		"empty password": {"arao", ""},
		"filter games":   {"*)(cn=*", "correct horse"},
	} {
		if _, err := a.Authenticate(context.Background(), config(s), c[0], c[1]); !errors.Is(err, ldapauth.ErrInvalidCredentials) {
			t.Errorf("%s: err = %v, want ErrInvalidCredentials", name, err)
		}
	}
	// An empty password never reached the directory as the person: an
	// unauthenticated bind is the classic LDAP sign-in bypass.
	n := 0
	for _, dn := range s.Binds() {
		if dn == asha.DN {
			n++
		}
	}
	if n != 1 {
		t.Errorf("binds as the person = %d, want 1 (only the wrong password)", n)
	}
}

func TestOnlyTheAllowedLoginAttributesMatch(t *testing.T) {
	s := ldaptest.Start(t, asha)
	cfg := config(s)
	cfg.LoginAttributes = []string{"upn"}
	a := &ldapauth.Authenticator{}
	if _, err := a.Authenticate(context.Background(), cfg, "arao", "correct horse"); !errors.Is(err, ldapauth.ErrInvalidCredentials) {
		t.Errorf("sAMAccountName with only UPN allowed: err = %v", err)
	}
	if _, err := a.Authenticate(context.Background(), cfg, "asha@corp.example", "correct horse"); err != nil {
		t.Errorf("UPN: %v", err)
	}
}

func TestADirectoryProblemIsNotACredentialFailure(t *testing.T) {
	s := ldaptest.Start(t, asha)
	a := &ldapauth.Authenticator{}
	cfg := config(s)
	cfg.BindPassword = "not the service password"
	if _, err := a.Authenticate(context.Background(), cfg, "arao", "correct horse"); !errors.Is(err, ldapauth.ErrDirectory) {
		t.Errorf("bad service account: err = %v, want ErrDirectory", err)
	}
	cfg = config(s)
	cfg.CAPEM = ""
	// The system roots do not trust the test CA: verification is on.
	if _, err := a.Authenticate(context.Background(), cfg, "arao", "correct horse"); !errors.Is(err, ldapauth.ErrDirectory) {
		t.Errorf("unverifiable certificate: err = %v, want ErrDirectory", err)
	}
	if err := a.Check(context.Background(), config(s)); err != nil {
		t.Errorf("Check: %v", err)
	}
}

func TestClearTextLDAPIsRefused(t *testing.T) {
	cfg := ldapauth.Config{URL: "ldap://dc.corp.example:389", BindDN: "CN=svc,DC=corp", BaseDN: "DC=corp",
		LoginAttributes: []string{"upn"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "StartTLS") {
		t.Errorf("ldap:// without StartTLS: err = %v", err)
	}
	cfg.StartTLS = true
	if err := cfg.Validate(); err != nil {
		t.Errorf("ldap:// with StartTLS: %v", err)
	}
	cfg.URL = "http://dc.corp.example"
	if cfg.Validate() == nil {
		t.Error("http:// accepted")
	}
}

func TestGroupRoleTakesTheHighestMappedRole(t *testing.T) {
	groups := []string{"cn=dlp analysts,ou=groups,dc=corp,dc=example", "dlp analysts", "security leads"}
	m := map[string]string{"DLP Analysts": "analyst", "Security Leads": "admin", "Auditors": "auditor"}
	if got := ldapauth.GroupRole(groups, m); got != "admin" {
		t.Errorf("GroupRole = %q, want admin", got)
	}
	if got := ldapauth.GroupRole([]string{"other"}, m); got != "" {
		t.Errorf("no match = %q", got)
	}
}
