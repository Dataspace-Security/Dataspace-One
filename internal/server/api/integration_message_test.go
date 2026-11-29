package api

import (
	"errors"
	"testing"
)

// D9: sentence-casing an integration error capitalised a leading hostname
// ("Localhost is a loopback name", "Qa.localhost is ...").
func TestIntegrationMessageKeepsALeadingHostnameOrIdentifier(t *testing.T) {
	for in, want := range map[string]string{
		"siem: localhost is a loopback name, which this deployment does not allow":    "localhost is a loopback name, which this deployment does not allow",
		"siem: qa.localhost is a loopback name, which this deployment does not allow": "qa.localhost is a loopback name, which this deployment does not allow",
		"ticketing: 10.0.0.5 is a private address":                                    "10.0.0.5 is a private address",
		"rbacRole grants a role that includes billing.change":                         "rbacRole grants a role that includes billing.change",
		"siem: the endpoint answered 500":                                             "The endpoint answered 500",
		"ticketing: name is required":                                                 "Name is required",
	} {
		if got := integrationMessage(errors.New(in)); got != want {
			t.Errorf("integrationMessage(%q) = %q, want %q", in, got, want)
		}
	}
}
