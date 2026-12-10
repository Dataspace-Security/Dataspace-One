package reports

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/server/compliance"
)

// The compliance catalogue names reports by id and title (it cannot import
// this package). Every report it names must exist here under that title, or
// a pack would send an auditor to a report that is not there.
func TestEvidenceLinksNameRealReports(t *testing.T) {
	titles := map[string]string{}
	for _, b := range Builtins() {
		titles[b.ID] = b.Title
	}
	for _, l := range compliance.AllEvidenceLinks() {
		if l.Report == "" {
			if l.Path == "" || l.Path[0] != '/' {
				t.Errorf("link %+v names neither a report nor a console path", l)
			}
			continue
		}
		got, ok := titles[l.Report]
		if !ok {
			t.Errorf("link names report %q, which is not in the catalogue", l.Report)
			continue
		}
		if got != l.Title {
			t.Errorf("report %q is titled %q here and %q in the compliance links", l.Report, got, l.Title)
		}
	}
}
