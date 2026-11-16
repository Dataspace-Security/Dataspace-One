package main

import "testing"

func TestValidateConsolePath(t *testing.T) {
	cases := []struct {
		path, site string
		ok         bool
	}{
		{"", "", true},
		{"/app", "", true},
		{"/app", "/site", true},
		{"/console/v2", "", true},
		{"", "/site", false},   // a website needs the console off the root
		{"app", "", false},     // relative
		{"/app/", "", false},   // trailing slash
		{"//app", "", false},   // empty segment
		{"/api", "", false},    // the API's prefix
		{"/api/x", "", false},  // under it
		{"/scim", "", false},   // SCIM
		{"/public", "", false}, // the public status API
	}
	for _, c := range cases {
		err := validateConsolePath(config{consolePath: c.path, siteDir: c.site})
		if (err == nil) != c.ok {
			t.Errorf("console-path %q site %q: err = %v, want ok=%v", c.path, c.site, err, c.ok)
		}
	}
}
