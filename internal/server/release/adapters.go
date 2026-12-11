package release

import (
	"fmt"
	"strconv"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// statusOf reads an engine's status string and its hold and pause marks as
// one Status. Engines say "rolling", "complete", "halted", "rolled_back" and
// the like; anything not recognised as moving or finished reads as stopped,
// so a release is never shown as active by mistake.
func statusOf(status string, held, paused bool) Status {
	switch {
	case paused || status == store.RolloutStatusPaused:
		return StatusPaused
	case status == "complete":
		return StatusComplete
	case status == "rolling" && held:
		return StatusHeld
	case status == "rolling":
		return StatusRolling
	default:
		return StatusStopped
	}
}

func presetOf(speed string) Preset {
	p := Preset(speed)
	if !ValidPreset(p) {
		return PresetStandard
	}
	return p.Normalize()
}

// FromPolicyRollout is a policy bundle rollout as a Release. scope is the
// device group's name, or "" for the tenant-wide bundle.
func FromPolicyRollout(r store.Rollout, scope string) Release {
	if scope == "" {
		scope = "All devices"
	}
	rel := Release{
		ID:        r.ID.String(),
		Type:      TypePolicy,
		Title:     "Policy bundle v" + strconv.FormatInt(r.BundleVersion, 10),
		Version:   strconv.FormatInt(r.BundleVersion, 10),
		Scope:     scope,
		Status:    statusOf(r.Status, r.HeldAt != nil, r.PausedAt != nil),
		Ring:      int(r.Ring),
		RingName:  RingName(int(r.Ring)),
		Preset:    presetOf(r.Speed),
		StartedAt: r.StartedAt,
		RingSince: r.RingEnteredAt,
	}
	rel.FinishedAt = r.CompletedAt
	switch {
	case r.PauseReason != nil && r.PausedAt != nil:
		rel.Reason = *r.PauseReason
	case r.HeldReason != nil && r.HeldAt != nil:
		rel.Reason = *r.HeldReason
	case r.HaltReason != nil:
		rel.Reason = *r.HaltReason
	}
	rel.Checks = []Check{{
		Name:   "Impact gate",
		Passed: r.HeldAt == nil,
		Detail: heldDetail(r),
	}}
	return rel
}

func heldDetail(r store.Rollout) string {
	if r.HeldAt != nil && r.HeldReason != nil {
		return *r.HeldReason
	}
	return ""
}

// FromAgentUpdate is an agent update rollout as a Release.
func FromAgentUpdate(u store.AgentUpdateRollout) Release {
	rel := Release{
		ID:        fmt.Sprint(u.ID),
		Type:      TypeAgent,
		Title:     "Agent " + u.Version,
		Version:   u.Version,
		Scope:     "All devices",
		Status:    statusOf(u.Status, false, false),
		Ring:      int(u.Ring),
		RingName:  RingName(int(u.Ring)),
		Preset:    presetOf(u.Speed),
		StartedAt: u.StartedAt,
		RingSince: u.RingEnteredAt,
	}
	rel.FinishedAt = u.CompletedAt
	if u.StartedBy != nil {
		rel.StartedBy = u.StartedBy.String()
	}
	if u.HaltReason != nil {
		rel.Reason = *u.HaltReason
	}
	if u.Rollback {
		rel.Title = "Agent " + u.Version + " (rollback)"
	}
	return rel
}
