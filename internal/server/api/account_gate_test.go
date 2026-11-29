package api

import (
	"net/http"
	"testing"
)

// writeExempt is an explicit list, so the table is the contract: what a
// read-only console still lets through, and that a path merely containing
// "/export" is not on it.
func TestWriteExempt(t *testing.T) {
	cases := []struct {
		method, path string
		want         bool
	}{
		{http.MethodGet, "/api/v1/devices", true},
		{http.MethodHead, "/api/v1/devices", true},
		{http.MethodOptions, "/api/v1/devices", true},
		{http.MethodGet, "/api/v1/compliance/export.csv", true},
		{http.MethodGet, "/api/v1/usage/export", true},

		{http.MethodDelete, "/api/v1/session", true},
		{http.MethodPost, "/api/v1/session", false},
		{http.MethodDelete, "/api/v1/sessions/0193", false},

		{http.MethodPost, "/api/v1/billing/plan", true},
		{http.MethodPut, "/api/v1/billing/details", true},
		{http.MethodPost, "/api/v1/account/suspend", true},
		{http.MethodPost, "/api/v1/accounting", false},
		{http.MethodPost, "/api/v1/billings", false},

		{http.MethodPost, "/api/v1/dsar/export", true},
		{http.MethodDelete, "/api/v1/dsar/export", false},
		{http.MethodDelete, "/api/v1/datasets/export", false},
		{http.MethodPost, "/api/v1/datasets/export", false},
		{http.MethodPost, "/api/v1/policies/export", false},
		{http.MethodPut, "/api/v1/exports/0193", false},

		{http.MethodPost, "/api/v1/auth/oidc/fallback", true},
		{http.MethodPut, "/api/v1/auth/oidc/config", false},

		{http.MethodPost, "/api/v1/workspaces/acme/switch", true},
		{http.MethodPost, "/api/v1/workspaces/acme/members", false},
		{http.MethodPost, "/api/v1/workspaces//switch", false},
		{http.MethodPost, "/api/v1/workspaces/a/b/switch", false},
		{http.MethodDelete, "/api/v1/workspaces/acme/switch", false},

		{http.MethodPost, "/api/v1/me/notifications/read", true},
		{http.MethodPost, "/api/v1/me/notifications/unread", true},
		{http.MethodPost, "/api/v1/me/releases/seen", true},
		{http.MethodPost, "/api/v1/onboarding/dismiss", true},
		{http.MethodPost, "/api/v1/onboarding/restore", true},
		{http.MethodPost, "/api/v1/me/notifications", false},
		{http.MethodPut, "/api/v1/me/notifications/read", false},

		{http.MethodPost, "/api/v1/policies", false},
		{http.MethodPut, "/api/v1/retention", false},
		{http.MethodDelete, "/api/v1/policies/0193", false},
	}
	for _, c := range cases {
		if got := writeExempt(c.method, c.path); got != c.want {
			t.Errorf("writeExempt(%s %s) = %v, want %v", c.method, c.path, got, c.want)
		}
	}
}

// suspensionExempt is narrower still: the door out, and nothing that reads
// or writes the suspended tenant's data.
func TestSuspensionExempt(t *testing.T) {
	cases := []struct {
		method, path string
		want         bool
	}{
		{http.MethodGet, "/api/v1/session", true},
		{http.MethodDelete, "/api/v1/session", true},
		{http.MethodGet, "/api/v1/account", true},
		{http.MethodPost, "/api/v1/workspaces/acme/switch", true},

		{http.MethodPost, "/api/v1/session", false},
		{http.MethodGet, "/api/v1/sessions", false},
		{http.MethodGet, "/api/v1/account/anything", false},
		{http.MethodGet, "/api/v1/devices", false},
		{http.MethodGet, "/api/v1/billing", false},
		{http.MethodPost, "/api/v1/me/notifications/read", false},
		{http.MethodGet, "/api/v1/workspaces", false},
		{http.MethodGet, "/api/v1/workspaces/acme/switch", false},
	}
	for _, c := range cases {
		if got := suspensionExempt(c.method, c.path); got != c.want {
			t.Errorf("suspensionExempt(%s %s) = %v, want %v", c.method, c.path, got, c.want)
		}
	}
}
