package ingest

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestEventLifecycleIsCheckedNotTrusted(t *testing.T) {
	on := true
	off := 99999
	ev := protocol.Event{
		Classification: protocol.Classification{Source: "rule", RuleID: "rule id; drop table", InheritedFrom: "/x"},
		Context: &protocol.EventContext{
			UTCOffsetMinutes: &off, CorporateNetwork: &on, Site: strings.Repeat("s", 1000),
			Country: "india", UserRisk: "apocalyptic",
			Compliance: map[string]bool{"os_patched": true, "made_up": false},
		},
	}
	var in store.IncomingEvent
	applyEventLifecycle(&in, ev)
	if in.LabelSource != "rule" || in.LabelRuleID != "" || in.LabelInheritedFrom != "" {
		t.Errorf("label fields: %+v", in)
	}
	var got protocol.EventContext
	if err := json.Unmarshal(in.PolicyContext, &got); err != nil {
		t.Fatal(err)
	}
	if got.UTCOffsetMinutes != nil || got.Country != "" || got.UserRisk != "" || len(got.Site) > maxContextString ||
		len(got.Compliance) != 1 || got.CorporateNetwork == nil {
		t.Errorf("context not bounded: %+v", got)
	}

	var none store.IncomingEvent
	applyEventLifecycle(&none, protocol.Event{Classification: protocol.Classification{Source: "telepathy"}})
	if none.LabelSource != "" || none.PolicyContext != nil {
		t.Errorf("unknown source or empty context stored: %+v", none)
	}
}
