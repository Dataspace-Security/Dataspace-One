package release

import (
	"encoding/json"
	"strings"
	"time"
)

// HistoryEntry is one thing that happened to a release: who did it, when,
// and the reason they gave. Every engine records its moves on the audit log
// against the release's own object, so history is that trail read back in one
// vocabulary.
type HistoryEntry struct {
	At     time.Time `json:"at"`
	By     string    `json:"by,omitempty"`
	Action string    `json:"action"`
	Label  string    `json:"label"`
	Reason string    `json:"reason,omitempty"`
	// Ring is the ring the move names, when it names one.
	Ring *int `json:"ring,omitempty"`
}

// AuditTarget is the object type and id a release's moves are audited under:
// a policy rollout is "rollout", an agent update "agent_update", a patch
// deployment "deployment" (keyed by its deployment id).
func AuditTarget(t Type, id string) (targetType, targetID string, ok bool) {
	switch t {
	case TypePolicy:
		return "rollout", id, true
	case TypeAgent:
		return "agent_update", id, true
	case TypePatch:
		return "deployment", id, true
	}
	return "", "", false
}

var historyLabels = map[string]string{
	"rollout.promote":           "Promoted to the next ring",
	"rollout.pause":             "Paused",
	"rollout.resume":            "Resumed",
	"rollout.halt":              "Halted",
	"rollout.rollback":          "Rolled back",
	"rollout.promote_all":       "Promoted through the rings",
	"rollout.ring_skipped":      "Skipped empty ring",
	"agent_update.start":        "Started",
	"agent_update.promote":      "Promoted to the next ring",
	"agent_update.pause":        "Paused",
	"agent_update.resume":       "Resumed",
	"agent_update.halt":         "Halted",
	"agent_update.rollback":     "Rolled back",
	"agent_update.promote_all":  "Promoted through the rings",
	"agent_update.ring_skipped": "Skipped empty ring",
	"deployment.paused":         "Paused",
	"deployment.auto_paused":    "Auto-paused",
	"deployment.ring_skipped":   "Skipped empty ring",
	"deployment.resumed":        "Resumed",
	"deployment.cancelled":      "Cancelled",
	"deployment.advanced":       "Promoted to the next ring",
	"deployment.approved":       "Approved",
	"deployment.rejected":       "Rejected",
	"deployment.created":        "Created",
}

// Label is an audit action in the console's words; an action with no entry
// reads as itself, so a move the table does not know is still shown.
func Label(action string) string {
	if l, ok := historyLabels[action]; ok {
		return l
	}
	return action
}

// FromAudit reads one audit row as a history entry. detail is the row's
// JSON detail; a reason may be under "reason" and a ring under "ring" or
// "to_ring", whichever the engine used.
func FromAudit(at time.Time, by, action string, detail []byte) HistoryEntry {
	e := HistoryEntry{At: at, By: strings.TrimSpace(by), Action: action, Label: Label(action)}
	var d map[string]any
	if len(detail) > 0 && json.Unmarshal(detail, &d) == nil {
		if s, ok := d["reason"].(string); ok {
			e.Reason = s
		}
		for _, k := range []string{"ring", "to_ring"} {
			if f, ok := d[k].(float64); ok {
				r := int(f)
				e.Ring = &r
				break
			}
		}
	}
	return e
}
