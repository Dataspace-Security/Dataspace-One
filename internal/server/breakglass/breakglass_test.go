package breakglass_test

import (
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/breakglass"
)

// 0084's bg_window CHECK and the Go limit must agree, or a request Go accepts
// is one the schema refuses.
func TestLimitsMatchTheSchema(t *testing.T) {
	if breakglass.MaxDuration != 2*time.Hour {
		t.Errorf("MaxDuration = %s, 0084 allows 2 hours", breakglass.MaxDuration)
	}
	if breakglass.DefaultDuration > breakglass.MaxDuration {
		t.Error("the default is longer than the maximum")
	}
	if breakglass.MinReasonLen != 15 {
		t.Errorf("MinReasonLen = %d, 0084 checks 15", breakglass.MinReasonLen)
	}
}
