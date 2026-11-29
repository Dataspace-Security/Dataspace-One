package api

import (
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// D2 (Detect live test): the System tab's count and its list must agree.
// A change approval is a request waiting on the reader, so it is Requests';
// and the System filter lists the complement of the other tabs, which is
// exactly what unreadByCategory counts as System.
func TestInboxSystemTabListsWhatItCounts(t *testing.T) {
	if got := notificationCategory("change_approval.requested"); got != "requests" {
		t.Fatalf("change_approval.requested is in %q, want requests", got)
	}
	rec := httptest.NewRecorder()
	f, ok := notificationFilterOf(rec, httptest.NewRequest("GET", "/api/v1/notifications?category=system", nil), false, 50)
	if !ok {
		t.Fatalf("category=system refused: %d", rec.Code)
	}
	if len(f.Kinds) != 0 {
		t.Fatalf("System lists a fixed set of kinds %v; a kind no tab names would be counted but not listed", f.Kinds)
	}
	for tab, kinds := range notificationCategories {
		for _, k := range kinds {
			excluded := slices.Contains(f.ExcludeKinds, k)
			if tab == "system" && excluded {
				t.Errorf("System excludes its own kind %s", k)
			}
			if tab != "system" && !excluded {
				t.Errorf("System lists %s, which %s counts", k, tab)
			}
		}
	}
}

// D6 (Detect live test): an export is named by the viewer's clock when the
// console sends its zone, and by UTC otherwise or for a zone Go cannot load.
func TestViewerNowUsesTheViewersZone(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/v1/events/export.csv?tz=Asia/Kolkata", nil)
	if _, off := viewerNow(r).Zone(); off != int((5*time.Hour + 30*time.Minute).Seconds()) {
		t.Fatalf("offset %d, want +05:30", off)
	}
	for _, q := range []string{"", "?tz=Not/AZone", "?tz="} {
		r := httptest.NewRequest("GET", "/api/v1/events/export.csv"+q, nil)
		if loc := viewerNow(r).Location(); loc != time.UTC {
			t.Fatalf("%q: location %v, want UTC", q, loc)
		}
	}
}
