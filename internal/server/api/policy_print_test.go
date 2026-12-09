package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// A printer allow list, a quantity limit and a watermark are ordinary
// policies the API stores; an empty or nonsensical print selector, and a
// watermark on a channel with nothing to mark, are refused with a reason.
func TestPrintPoliciesAreAcceptedAndRefusedHonestly(t *testing.T) {
	ok := map[string]map[string]any{
		"only approved printers": {
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"print"}},
				map[string]any{"not": map[string]any{"print": map[string]any{"printers": []string{"Corp-*"}}}},
			}},
			"action": map[string]any{"verdict": "block"},
		},
		"no more than 200 pages a day": {
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"print"}},
				map[string]any{"print": map[string]any{"min_pages_today": 201}},
			}},
			"action": map[string]any{"verdict": "block"},
		},
		"approval for big restricted jobs": {
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"print"}},
				map[string]any{"print": map[string]any{"min_pages": 50}},
				map[string]any{"data": map[string]any{"label": "RESTRICTED"}},
			}},
			"action": map[string]any{"verdict": "approve"},
		},
		"watermark every printed page": {
			"match":  map[string]any{"channel": []string{"print"}},
			"action": map[string]any{"verdict": "log", "watermark": true},
		},
		"watermark the screen": {
			"match":  map[string]any{"channel": []string{"screenshot"}},
			"action": map[string]any{"verdict": "log", "watermark": true},
		},
		"print to PDF is a file": {
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"print"}},
				map[string]any{"print": map[string]any{"virtual": true}},
				map[string]any{"data": map[string]any{"label": "RESTRICTED"}},
			}},
			"action": map[string]any{"verdict": "quarantine"},
		},
	}
	for name, doc := range ok {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
				"name": name, "severity": "high", "enabled": true, "document": doc,
			})
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d: %s", rec.Code, rec.Body)
			}
		})
	}

	bad := map[string]struct {
		doc  map[string]any
		says string
	}{
		"an empty print selector": {map[string]any{
			"match":  map[string]any{"all": []any{map[string]any{"channel": []string{"print"}}, map[string]any{"print": map[string]any{}}}},
			"action": map[string]any{"verdict": "block"},
		}, "print names no printer"},
		"a negative page count": {map[string]any{
			"match":  map[string]any{"all": []any{map[string]any{"channel": []string{"print"}}, map[string]any{"print": map[string]any{"min_pages": -1}}}},
			"action": map[string]any{"verdict": "block"},
		}, "cannot be negative"},
		"a blank printer name": {map[string]any{
			"match":  map[string]any{"all": []any{map[string]any{"channel": []string{"print"}}, map[string]any{"print": map[string]any{"printers": []string{"  "}}}}},
			"action": map[string]any{"verdict": "block"},
		}, "not a printer name"},
		"a watermark on USB": {map[string]any{
			"match":  map[string]any{"channel": []string{"usb"}},
			"action": map[string]any{"verdict": "log", "watermark": true},
		}, "watermark"},
		"an allow that needs a print condition to be false": {map[string]any{
			"match": map[string]any{"all": []any{
				map[string]any{"channel": []string{"print"}},
				map[string]any{"not": map[string]any{"print": map[string]any{"printers": []string{"Home-*"}}}},
			}},
			"action": map[string]any{"verdict": "allow"},
		}, "too old to read"},
	}
	for name, tc := range bad {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
				"name": name, "severity": "high", "enabled": true, "document": tc.doc,
			})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400: %s", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), tc.says) {
				t.Errorf("refusal does not say %q: %s", tc.says, rec.Body)
			}
		})
	}
}
