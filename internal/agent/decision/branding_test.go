package decision

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
)

// PRD 15: the workspace's product name and colour reach the prompt only as
// plain text and #rrggbb; anything else leaves the prompt as it was.
func TestBrandingIsPassedOnOnlyWhenSafeToRender(t *testing.T) {
	cases := []struct {
		in        policy.Branding
		name, col string
	}{
		{policy.Branding{ProductName: "Acme Shield", Color: "#1D4ED8"}, "Acme Shield", "#1d4ed8"},
		{policy.Branding{ProductName: "<img src=x onerror=alert(1)>", Color: "red"}, "", ""},
		{policy.Branding{ProductName: "Line\nbreak", Color: "#12345"}, "", ""},
		{policy.Branding{ProductName: "  Spaced  ", Color: ""}, "Spaced", ""},
	}
	for _, c := range cases {
		b := c.in
		name, col := branding(&policy.Bundle{Branding: &b})
		if name != c.name || col != c.col {
			t.Errorf("branding(%+v) = %q, %q; want %q, %q", c.in, name, col, c.name, c.col)
		}
	}
	if n, c := branding(&policy.Bundle{}); n != "" || c != "" {
		t.Errorf("no branding = %q, %q", n, c)
	}
}
