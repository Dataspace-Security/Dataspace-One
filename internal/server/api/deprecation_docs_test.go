package api_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/docs"
	"github.com/dataspace-security/dssone/internal/server/api"
)

// TestDeprecationsAreDocumented keeps docs/RELEASES.md's API deprecations
// table and the routes that send Deprecation / Sunset headers in step: a
// client reading either must get the same list and the same dates.
func TestDeprecationsAreDocumented(t *testing.T) {
	md := docs.ReleasesMD
	for _, d := range api.Deprecations() {
		row := "| `" + d.Method + " " + d.Path + "` | " + d.Since.Format("2006-01-02") + " | " +
			d.Sunset.Format("2006-01-02") + " | `" + d.Method + " " + d.Successor + "` |"
		if !strings.Contains(md, row) {
			t.Errorf("docs/RELEASES.md is missing the deprecation row\n%s", row)
		}
		if !d.Sunset.After(d.Since) {
			t.Errorf("%s %s: sunset %s is not after deprecation %s", d.Method, d.Path, d.Sunset, d.Since)
		}
	}
}
