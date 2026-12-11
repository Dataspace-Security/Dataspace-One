package agentapi

import (
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestActivityAcceptable(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	ok := protocol.Activity{ActivityID: "a", Channel: "usb", OccurredAt: now}
	if !activityAcceptable(ok, now) {
		t.Fatal("a well-formed record was refused")
	}
	for name, mut := range map[string]func(*protocol.Activity){
		"no id":       func(a *protocol.Activity) { a.ActivityID = "" },
		"long id":     func(a *protocol.Activity) { a.ActivityID = strings.Repeat("x", 65) },
		"no channel":  func(a *protocol.Activity) { a.Channel = "" },
		"zero time":   func(a *protocol.Activity) { a.OccurredAt = time.Time{} },
		"future":      func(a *protocol.Activity) { a.OccurredAt = now.Add(48 * time.Hour) },
		"decade gone": func(a *protocol.Activity) { a.OccurredAt = now.AddDate(-11, 0, 0) },
	} {
		a := ok
		mut(&a)
		if activityAcceptable(a, now) {
			t.Errorf("%s: accepted", name)
		}
	}
}
