package breakglass_test

import (
	"errors"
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

// ValidateMinutes checks a requested window against the workspace's cap:
// 0 is "the default" and always passes, the cap itself passes, more is the
// ErrTooLong sentinel named with the cap, and negative is bad.
func TestValidateMinutes(t *testing.T) {
	if err := breakglass.ValidateMinutes(0, 120); err != nil {
		t.Errorf("0 (the default) = %v, want nil", err)
	}
	if err := breakglass.ValidateMinutes(120, 120); err != nil {
		t.Errorf("the cap itself = %v, want nil", err)
	}
	if err := breakglass.ValidateMinutes(60, 60); err != nil {
		t.Errorf("inside a tightened cap = %v, want nil", err)
	}
	err := breakglass.ValidateMinutes(121, 120)
	if !errors.Is(err, breakglass.ErrTooLong) {
		t.Errorf("past the cap = %v, want ErrTooLong", err)
	}
	err = breakglass.ValidateMinutes(61, 60)
	if !errors.Is(err, breakglass.ErrTooLong) {
		t.Errorf("past a tightened cap = %v, want ErrTooLong", err)
	}
	if err := breakglass.ValidateMinutes(-1, 120); err != breakglass.ErrBadDuration {
		t.Errorf("negative = %v, want ErrBadDuration", err)
	}
}
