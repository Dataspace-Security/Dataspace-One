package bundle

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/policy"
)

func TestDroppedDatasetNames(t *testing.T) {
	policies := []policy.Policy{{
		Match: policy.Condition{Data: &policy.DataCondition{Dataset: "vip"}},
	}}
	if got := droppedDatasetNames(policies, nil); len(got) != 1 || got[0] != "vip" {
		t.Fatalf("missing = %v", got)
	}
	if got := droppedDatasetNames(policies, []edm.Index{{Dataset: "vip"}}); len(got) != 0 {
		t.Fatalf("present dataset was reported missing: %v", got)
	}
}
