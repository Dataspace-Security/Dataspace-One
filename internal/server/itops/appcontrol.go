package itops

import (
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// AppControlSettingsFor is the app-control part of a device's ops document.
//
// One safety net: an allow list in enforce mode with no allow rule would
// stop every program that is not the operating system's own on every
// device at once. That is never what an administrator meant, so such a
// list goes out in audit mode until it has at least one allow rule.
func AppControlSettingsFor(o AppControlOptions, rules []store.AppRule) *protocol.AppControlSettings {
	ac := &protocol.AppControlSettings{Mode: o.Mode, List: o.List, WindowsNative: o.WindowsNative,
		Rules: make([]protocol.AppRule, 0, len(rules))}
	allows := 0
	for _, r := range rules {
		action := r.Action
		if action == "" {
			action = protocol.AppRuleBlock
		}
		if action == protocol.AppRuleAllow {
			allows++
		}
		ac.Rules = append(ac.Rules, protocol.AppRule{ID: r.ID.String(), Match: r.Match, Value: r.Value, Action: action})
	}
	if ac.List == protocol.AppListAllow && ac.Mode == protocol.AppControlEnforce && allows == 0 {
		ac.Mode = protocol.AppControlAudit
	}
	return ac
}
