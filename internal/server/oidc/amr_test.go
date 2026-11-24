package oidc_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/server/oidc"
)

func TestAssertedMFA(t *testing.T) {
	for _, c := range []struct {
		amr  []string
		acr  string
		want bool
	}{
		{nil, "", false},
		{[]string{"pwd"}, "", false},
		{[]string{"pwd", "mfa"}, "", true},
		{[]string{"pwd", "otp"}, "", true},
		{[]string{"hwk"}, "", true},
		{[]string{"face"}, "", false},
		{nil, "http://schemas.openid.net/pape/policies/2007/06/multi-factor", true},
		{nil, "urn:okta:loa:2fa:any", false},
		{nil, "https://refeds.org/profile/mfa", true},
		{nil, "urn:mace:incommon:iap:silver", false},
		{nil, "aal2", true},
	} {
		if got := oidc.AssertedMFA(c.amr, c.acr); got != c.want {
			t.Errorf("AssertedMFA(%v, %q) = %v, want %v", c.amr, c.acr, got, c.want)
		}
	}
}
