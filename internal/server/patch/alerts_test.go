package patch

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/server/notify"
)

func TestConditionAlertKindsAreInTheCatalogue(t *testing.T) {
	for _, kind := range []string{kindOutOfSupport, kindStaleIntel, kindExpiringCert, kindExpiringException} {
		if _, ok := notify.Lookup(kind); !ok {
			t.Errorf("kind %q is not in the notification catalogue", kind)
		}
	}
	if _, ok := notify.Lookup("patch.exception.expiring"); ok {
		t.Fatal("patch.exception.expiring must not be a catalogue kind; the real one is patch.expiring_exception")
	}
}
