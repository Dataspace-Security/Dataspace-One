package changeapproval_test

import (
	"encoding/json"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/changeapproval"
)

// The request and the decision are shown to refer to the same change by the
// params hash, so it must not depend on key order or spacing -- Postgres
// rewrites jsonb on the way back out.
func TestParamsHashIsStableAcrossFormatting(t *testing.T) {
	a := changeapproval.ParamsHash(json.RawMessage(`{"event_days":90,"lake_days":400}`))
	b := changeapproval.ParamsHash(json.RawMessage(`{ "lake_days": 400,   "event_days": 90 }`))
	if a != b {
		t.Errorf("hash differs for the same params: %s vs %s", a, b)
	}
	c := changeapproval.ParamsHash(json.RawMessage(`{"event_days":91,"lake_days":400}`))
	if a == c {
		t.Error("hash is the same for different params")
	}
}
