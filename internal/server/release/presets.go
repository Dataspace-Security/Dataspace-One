package release

import "time"

// Preset is one rollout speed shared by every release type. The three names
// are the existing speeds (internal/server/rollout.Speed*); a preset only
// gathers what each engine does with them, so the console can offer one set
// of choices.
type Preset string

const (
	PresetStandard  Preset = "standard"
	PresetCautious  Preset = "cautious"
	PresetEmergency Preset = "emergency"
)

// PresetInfo says what a preset means in plain words, and what it asks of
// the engines underneath.
type PresetInfo struct {
	Label       string `json:"label"`
	Description string `json:"description"`
	// AutoPromote is whether a ring widens on its own once its checks pass.
	AutoPromote bool `json:"auto_promote"`
	// SkipsSoak is whether the soak wait and the impact gate are skipped.
	SkipsSoak bool `json:"skips_soak"`
	// NeedsSecondApprover is whether a second person must approve the start.
	NeedsSecondApprover bool `json:"needs_second_approver"`
}

// Presets lists the presets in the order the console offers them.
var Presets = []Preset{PresetStandard, PresetCautious, PresetEmergency}

var presetInfo = map[Preset]PresetInfo{
	PresetStandard: {
		Label:       "Standard",
		Description: "Each ring soaks, then widens on its own while the checks pass.",
		AutoPromote: true,
	},
	PresetCautious: {
		Label:       "Cautious",
		Description: "Same checks and soak, but a person widens every ring.",
	},
	PresetEmergency: {
		Label:               "Emergency",
		Description:         "No soak and no impact gate, for a fix that must reach the fleet now. A second person approves it.",
		AutoPromote:         true,
		SkipsSoak:           true,
		NeedsSecondApprover: true,
	},
}

// ValidPreset reports whether p names a preset. Empty is standard.
func ValidPreset(p Preset) bool {
	if p == "" {
		return true
	}
	_, ok := presetInfo[p]
	return ok
}

// Normalize maps empty to standard.
func (p Preset) Normalize() Preset {
	if p == "" {
		return PresetStandard
	}
	return p
}

// Info is what the preset means; an unknown preset reads as standard.
func (p Preset) Info() PresetInfo {
	if i, ok := presetInfo[p.Normalize()]; ok {
		return i
	}
	return presetInfo[PresetStandard]
}

// Soak is how long each ring holds a release of type t at this preset before
// it may widen. These are the engines' own figures (a policy bundle 30
// minutes, an agent an hour, a patch a day); Emergency skips the wait.
func (p Preset) Soak(t Type) time.Duration {
	if p.Info().SkipsSoak {
		return 0
	}
	switch t {
	case TypeAgent:
		return time.Hour
	case TypePatch:
		return 24 * time.Hour
	default:
		return 30 * time.Minute
	}
}
