package itops

import (
	"encoding/json"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func TestAppControlSettingsFor(t *testing.T) {
	block := store.AppRule{ID: uuid.New(), Match: "name", Value: "nc"}
	allow := store.AppRule{ID: uuid.New(), Match: "publisher", Value: "Contoso*", Action: "allow"}
	ac := AppControlSettingsFor(AppControlOptions{Mode: "enforce", List: "allow", WindowsNative: "auto"}, []store.AppRule{block, allow})
	if ac.Mode != "enforce" || ac.List != "allow" || ac.WindowsNative != "auto" || len(ac.Rules) != 2 ||
		ac.Rules[0].Action != "block" || ac.Rules[1].Action != "allow" {
		t.Fatalf("settings = %+v", ac)
	}
	// An allow list with nothing allowed is never enforced.
	if ac := AppControlSettingsFor(AppControlOptions{Mode: "enforce", List: "allow"}, []store.AppRule{block}); ac.Mode != "audit" {
		t.Fatalf("empty allow list enforced: %+v", ac)
	}
}

func TestAppControlOptions(t *testing.T) {
	if o := AppControlOptionsOf([]byte(`{"mode":"learning","list":"allow","windows_native":"wdac"}`)); o.Mode != "learning" || o.List != "allow" || o.WindowsNative != "wdac" {
		t.Fatalf("options = %+v", o)
	}
	if o := AppControlOptionsOf([]byte(`{"mode":"x","list":"y","windows_native":"z"}`)); o.Mode != "audit" || o.List != "block" || o.WindowsNative != "" {
		t.Fatalf("garbage options = %+v", o)
	}
	for _, bad := range []string{`{"mode":"x"}`, `{"list":"x"}`, `{"windows_native":"x"}`} {
		if _, err := Normalize(protocol.CapabilityAppControl, json.RawMessage(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	raw, err := Normalize(protocol.CapabilityAppControl, json.RawMessage(`{"mode":"learning"}`))
	if err != nil || string(raw) != `{"mode":"learning","list":"block"}` {
		t.Fatalf("valid = %s %v", raw, err)
	}
}
