package automation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/google/uuid"
)

// The action catalogue. A workflow can do these things and nothing else:
// an action type, or a parameter, that is not listed here is refused when
// the workflow is saved, and the engine refuses it again when it runs (a
// definition is re-read from its version row, never trusted from memory).

// Action types.
const (
	ActionNotify             = "notify"
	ActionCreateTicket       = "create_ticket"
	ActionAssign             = "assign"
	ActionTag                = "tag"
	ActionRunScript          = "run_script"
	ActionStartPatchDeploy   = "start_patch_deployment"
	ActionIsolateDevice      = "isolate_device"
	ActionPauseRollout       = "pause_rollout"
	ActionCollectDiagnostics = "collect_diagnostics"
	maxActions               = 10
	maxRecoveryPlan          = 2000
	minReason                = 10
	maxReason                = 500
	rolloutKindPatch         = "patch_deployment"
	rolloutKindPolicy        = "policy_rollout"
	sourceTrigger            = "trigger"
	sourceList               = "list"
	sourceGroup              = "group"
	sourceFixed              = "fixed"
	paramDeviceSource        = "device_source"
	paramDeviceIDs           = "device_ids"
	paramGroupIDs            = "group_ids"
	defaultMaxFailures       = 5
	minAttemptsForStopRatio  = 3
	maxIsolationHoursAnyCase = 168
)

// Param types.
const (
	ParamString   = "string"
	ParamText     = "text"
	ParamInt      = "int"
	ParamUUID     = "uuid"
	ParamUUIDList = "uuid_list"
	ParamEnum     = "enum"
)

// ParamSpec is one typed parameter of an action.
type ParamSpec struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Label    string   `json:"label"`
	Required bool     `json:"required"`
	Enum     []string `json:"enum,omitempty"`
	Min      int      `json:"min,omitempty"`
	Max      int      `json:"max,omitempty"`
	Help     string   `json:"help,omitempty"`
}

// ActionSpec is one catalogue entry.
type ActionSpec struct {
	Type  string `json:"type"`
	Label string `json:"label"`
	// Risk is the action's level; empty for run_script, whose level is its
	// script's tier (ScriptTierRisk), fixed when the workflow is saved.
	Risk     Risk   `json:"risk,omitempty"`
	RiskNote string `json:"risk_note"`
	// Target is what the action acts on, one at a time.
	Target string `json:"target"`
	// Permission is what the author (and anyone who runs it by hand, or
	// pre-authorises it) must hold themselves: a workflow is never a way to
	// do what its author may not.
	Permission rbac.Permission `json:"permission,omitempty"`
	// DefaultMaxTargets is the bound when the action sets none.
	DefaultMaxTargets int         `json:"default_max_targets"`
	Params            []ParamSpec `json:"params"`
}

var deviceParams = []ParamSpec{
	{Name: paramDeviceSource, Type: ParamEnum, Label: "Which devices", Required: true,
		Enum: []string{sourceTrigger, sourceList, sourceGroup},
		Help: "trigger: the device in the event; list: the devices named; group: every live device in the groups named"},
	{Name: paramDeviceIDs, Type: ParamUUIDList, Label: "Devices", Max: 200},
	{Name: paramGroupIDs, Type: ParamUUIDList, Label: "Device groups", Max: 20},
}

func withDevices(ps ...ParamSpec) []ParamSpec { return append(slices.Clone(deviceParams), ps...) }

// Catalogue is every action, in the order the console lists it.
var Catalogue = []ActionSpec{
	{Type: ActionNotify, Label: "Notify a channel", Risk: R1, Target: "channel",
		RiskNote:          "Sends a message to a channel the workspace configured; changes nothing.",
		DefaultMaxTargets: 1, Params: []ParamSpec{
			{Name: "route_id", Type: ParamUUID, Label: "Notification channel", Required: true},
			{Name: "message", Type: ParamText, Label: "Message", Max: 500},
		}},
	{Type: ActionCreateTicket, Label: "Create a ticket", Risk: R1, Target: "incident",
		RiskNote:          "Opens (or finds) a record for the incident in a ticketing destination.",
		DefaultMaxTargets: 1, Params: []ParamSpec{
			{Name: "destination", Type: ParamString, Label: "Ticketing destination", Required: true, Max: 100},
		}},
	{Type: ActionAssign, Label: "Assign the incident", Risk: R2, Target: "incident", Permission: rbac.IncidentTriage,
		RiskNote:          "Gives an unowned incident to a member; never takes one from someone.",
		DefaultMaxTargets: 1, Params: []ParamSpec{
			{Name: "user_id", Type: ParamUUID, Label: "Member", Required: true},
		}},
	{Type: ActionTag, Label: "Tag the incident", Risk: R2, Target: "incident", Permission: rbac.IncidentTriage,
		RiskNote:          "Adds a label to the incident.",
		DefaultMaxTargets: 1, Params: []ParamSpec{
			{Name: "tag", Type: ParamString, Label: "Tag", Required: true, Max: 40},
		}},
	{Type: ActionRunScript, Label: "Run an approved script", Target: "device", Permission: rbac.ScriptRun,
		RiskNote:          "The script's tier sets the level: read-only R2, change R3, high R4.",
		DefaultMaxTargets: 10, Params: withDevices(
			ParamSpec{Name: "script_id", Type: ParamUUID, Label: "Script", Required: true},
			ParamSpec{Name: "version", Type: ParamInt, Label: "Script version", Min: 0, Max: 100000,
				Help: "0 pins the current version when the workflow is saved"},
			ParamSpec{Name: "reason", Type: ParamText, Label: "Reason (goes in the audit log)", Required: true,
				Min: minReason, Max: maxReason},
		)},
	{Type: ActionStartPatchDeploy, Label: "Start a patch deployment", Risk: R3, Target: "package", Permission: rbac.PatchDeploy,
		RiskNote:          "Creates a fleet-ring deployment of a patch; the patch approval policy still applies.",
		DefaultMaxTargets: 1, Params: []ParamSpec{
			{Name: "package_source", Type: ParamEnum, Label: "Which patch", Required: true, Enum: []string{sourceTrigger, sourceFixed}},
			{Name: "package_id", Type: ParamString, Label: "Patch package", Max: 200},
			{Name: "speed", Type: ParamEnum, Label: "Speed", Enum: []string{"standard", "cautious"}},
			{Name: "justification", Type: ParamText, Label: "Justification", Required: true, Min: minReason, Max: maxReason},
		}},
	{Type: ActionIsolateDevice, Label: "Isolate a device", Risk: R4, Target: "device", Permission: rbac.DeviceIsolate,
		RiskNote:          "Takes a device (and its user) off the network until a set time.",
		DefaultMaxTargets: 1, Params: withDevices(
			ParamSpec{Name: "duration_hours", Type: ParamInt, Label: "Hours", Required: true, Min: 1, Max: maxIsolationHoursAnyCase},
			ParamSpec{Name: "reason", Type: ParamText, Label: "Reason (goes in the audit log)", Required: true,
				Min: minReason, Max: maxReason},
		)},
	{Type: ActionPauseRollout, Label: "Pause a rollout", Risk: R2, Target: "rollout", Permission: rbac.PatchDeploy,
		RiskNote:          "Stops a patch deployment or policy rollout widening until someone resumes it.",
		DefaultMaxTargets: 1, Params: []ParamSpec{
			{Name: "rollout_kind", Type: ParamEnum, Label: "What to pause", Required: true,
				Enum: []string{rolloutKindPatch, rolloutKindPolicy}},
			{Name: "source", Type: ParamEnum, Label: "Which one", Required: true, Enum: []string{sourceTrigger, sourceFixed},
				Help: "trigger: the deployment in the event; fixed: the id given"},
			{Name: "id", Type: ParamString, Label: "Deployment or rollout id", Max: 100},
			{Name: "reason", Type: ParamText, Label: "Reason", Required: true, Min: 3, Max: maxReason},
		}},
	{Type: ActionCollectDiagnostics, Label: "Collect diagnostics", Risk: R0, Target: "device",
		RiskNote:          "Reads what the server knows about a device (agent, health, coverage, isolation) into the run log.",
		DefaultMaxTargets: 25, Params: withDevices()},
}

// ActionByType looks an action up.
func ActionByType(t string) (ActionSpec, bool) {
	for _, a := range Catalogue {
		if a.Type == t {
			return a, true
		}
	}
	return ActionSpec{}, false
}

// PermissionFor is what a person must hold to put an action in a workflow,
// run it by hand, or pre-authorise it. Pausing a policy rollout is a
// rollout right, not a patch one.
func PermissionFor(a Action) rbac.Permission {
	if a.Type == ActionPauseRollout && a.str("rollout_kind") == rolloutKindPolicy {
		return rbac.RolloutManage
	}
	spec, _ := ActionByType(a.Type)
	return spec.Permission
}

// Action is one step of a workflow as saved.
type Action struct {
	Type   string         `json:"type"`
	Params map[string]any `json:"params"`
	// MaxTargets bounds the targets one run may touch (1..HardCap(Risk)).
	MaxTargets int `json:"max_targets"`
	// RecoveryPlan says how to undo the action; required for R4.
	RecoveryPlan string `json:"recovery_plan,omitempty"`
	// Risk is fixed at save: the catalogue's, or the script tier's.
	Risk Risk `json:"risk"`
	// ScriptTier records the tier the risk came from (run_script only).
	ScriptTier string `json:"script_tier,omitempty"`
}

func (a Action) str(name string) string {
	s, _ := a.Params[name].(string)
	return s
}

func (a Action) integer(name string) int {
	f, _ := toFloat(a.Params[name])
	return int(f)
}

func (a Action) id(name string) uuid.UUID {
	id, _ := uuid.Parse(a.str(name))
	return id
}

func (a Action) ids(name string) []uuid.UUID {
	var out []uuid.UUID
	switch l := a.Params[name].(type) {
	case []any:
		for _, v := range l {
			if s, ok := v.(string); ok {
				if id, err := uuid.Parse(s); err == nil {
					out = append(out, id)
				}
			}
		}
	case []string:
		for _, s := range l {
			if id, err := uuid.Parse(s); err == nil {
				out = append(out, id)
			}
		}
	}
	return out
}

// TriggerDef is what starts a workflow.
type TriggerDef struct {
	Type string `json:"type"`
	// Cron and TimeZone, for a schedule.
	Cron     string `json:"cron,omitempty"`
	TimeZone string `json:"timezone,omitempty"`
}

// StopRule ends a run early when too many targets fail: more than
// MaxFailures, or a failed share above MaxFailureRatio once at least three
// targets were tried (or at the end of an action).
type StopRule struct {
	MaxFailures     int     `json:"max_failures"`
	MaxFailureRatio float64 `json:"max_failure_ratio"`
}

// Definition is a workflow version's body.
type Definition struct {
	Trigger    TriggerDef `json:"trigger"`
	Conditions Conditions `json:"conditions"`
	Actions    []Action   `json:"actions"`
	Stop       StopRule   `json:"stop"`
}

// ScriptTierLookup reports a script version's tier and number (version 0
// means the current one), for run_script actions at save time.
type ScriptTierLookup func(scriptID uuid.UUID, version int) (pinned int, tier string, err error)

// ParseDefinition validates a definition from its JSON and returns it
// normalised: every parameter typed, defaults filled, each action's risk
// fixed (script versions pinned through lookup). Anything outside the
// catalogue is an error. lookup may be nil only when no action runs a
// script.
func ParseDefinition(raw json.RawMessage, lookup ScriptTierLookup) (Definition, error) {
	var d Definition
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return Definition{}, fmt.Errorf("the workflow does not read: %v", err)
	}
	d.Trigger.Type = strings.TrimSpace(d.Trigger.Type)
	trig, ok := TriggerByName(d.Trigger.Type)
	if !ok {
		names := make([]string, len(Triggers))
		for i, t := range Triggers {
			names[i] = t.Name
		}
		return Definition{}, fmt.Errorf("the trigger must be one of %s", strings.Join(names, ", "))
	}
	if d.Trigger.Type == TriggerSchedule {
		c, err := ParseCron(d.Trigger.Cron, d.Trigger.TimeZone)
		if err != nil {
			return Definition{}, fmt.Errorf("schedule: %w", err)
		}
		d.Trigger.Cron, d.Trigger.TimeZone = c.Expr, c.TimeZone
	} else if d.Trigger.Cron != "" || d.Trigger.TimeZone != "" {
		return Definition{}, errors.New("only a schedule trigger takes a cron expression and time zone")
	}
	var err error
	if d.Conditions, err = checkConditions(d.Conditions, trig); err != nil {
		return Definition{}, err
	}
	if len(d.Actions) == 0 {
		return Definition{}, errors.New("a workflow needs at least one action")
	}
	if len(d.Actions) > maxActions {
		return Definition{}, fmt.Errorf("a workflow has at most %d actions", maxActions)
	}
	for i := range d.Actions {
		if d.Actions[i], err = checkAction(d.Actions[i], trig, lookup); err != nil {
			return Definition{}, fmt.Errorf("action %d: %w", i+1, err)
		}
	}
	if d.Stop.MaxFailures < 0 || d.Stop.MaxFailures > 1000 {
		return Definition{}, errors.New("max_failures must be 0 to 1000")
	}
	if d.Stop.MaxFailureRatio < 0 || d.Stop.MaxFailureRatio > 1 || math.IsNaN(d.Stop.MaxFailureRatio) {
		return Definition{}, errors.New("max_failure_ratio must be between 0 and 1")
	}
	if d.Stop.MaxFailures == 0 && d.Stop.MaxFailureRatio == 0 {
		d.Stop.MaxFailures = defaultMaxFailures
	}
	return d, nil
}

func checkAction(a Action, trig TriggerSpec, lookup ScriptTierLookup) (Action, error) {
	a.Type = strings.TrimSpace(a.Type)
	spec, ok := ActionByType(a.Type)
	if !ok {
		if deviceActions[a.Type] {
			return a, fmt.Errorf("%q is not in the action catalogue; use isolate_device for isolation", a.Type)
		}
		return a, fmt.Errorf("%q is not in the action catalogue", a.Type)
	}
	params, err := checkParams(spec, a.Params)
	if err != nil {
		return a, err
	}
	clean := Action{Type: a.Type, Params: params, MaxTargets: a.MaxTargets,
		RecoveryPlan: strings.TrimSpace(a.RecoveryPlan), Risk: spec.Risk}
	if utf8.RuneCountInString(clean.RecoveryPlan) > maxRecoveryPlan {
		return a, fmt.Errorf("the recovery plan is longer than %d characters", maxRecoveryPlan)
	}

	// What the action reads from the event must be something the trigger
	// carries.
	need := func(field string) error {
		if _, ok := trig.field(field); !ok {
			return fmt.Errorf("the %s trigger carries no %s to act on", trig.Name, field)
		}
		return nil
	}
	switch spec.Target {
	case "incident":
		if err := need("incident_id"); err != nil {
			return a, err
		}
	case "device":
		switch clean.str(paramDeviceSource) {
		case sourceTrigger:
			if err := need("device_id"); err != nil {
				return a, err
			}
		case sourceList:
			if len(clean.ids(paramDeviceIDs)) == 0 {
				return a, errors.New("name at least one device")
			}
		case sourceGroup:
			if len(clean.ids(paramGroupIDs)) == 0 {
				return a, errors.New("name at least one device group")
			}
		}
	}
	switch a.Type {
	case ActionTag:
		clean.Params["tag"] = strings.ToLower(clean.str("tag"))
		if !tagRe.MatchString(clean.str("tag")) {
			return a, errors.New("a tag is 1-40 lowercase letters, digits, space or _ . : / -")
		}
	case ActionStartPatchDeploy:
		switch clean.str("package_source") {
		case sourceTrigger:
			if err := need("package_id"); err != nil {
				return a, err
			}
		case sourceFixed:
			if clean.str("package_id") == "" {
				return a, errors.New("name the patch package")
			}
		}
		if clean.str("speed") == "" {
			clean.Params["speed"] = "standard"
		}
	case ActionPauseRollout:
		switch clean.str("source") {
		case sourceTrigger:
			if clean.str("rollout_kind") != rolloutKindPatch {
				return a, errors.New("only a patch deployment can come from the event; name the policy rollout")
			}
			if err := need("deployment_id"); err != nil {
				return a, err
			}
		case sourceFixed:
			if clean.str("id") == "" {
				return a, errors.New("name the deployment or rollout to pause")
			}
			if clean.str("rollout_kind") == rolloutKindPolicy {
				if _, err := uuid.Parse(clean.str("id")); err != nil {
					return a, errors.New("a policy rollout id is a UUID")
				}
			}
		}
	case ActionRunScript:
		if lookup == nil {
			return a, errors.New("scripts cannot be checked here")
		}
		pinned, tier, err := lookup(clean.id("script_id"), clean.integer("version"))
		if err != nil {
			return a, fmt.Errorf("script: %w", err)
		}
		clean.Params["version"] = float64(pinned)
		clean.ScriptTier = tier
		clean.Risk = ScriptTierRisk(tier)
	}
	if !clean.Risk.Valid() {
		return a, errors.New("the action has no risk level")
	}
	if clean.Risk == R4 && clean.RecoveryPlan == "" {
		return a, errors.New("an R4 action needs a recovery plan: say how it is undone and who does it")
	}
	cap := HardCap(clean.Risk)
	if clean.MaxTargets == 0 {
		clean.MaxTargets = min(spec.DefaultMaxTargets, cap)
	}
	if clean.MaxTargets < 1 || clean.MaxTargets > cap {
		return a, fmt.Errorf("max_targets for an %s action is 1 to %d", clean.Risk, cap)
	}
	return clean, nil
}

// checkParams types every parameter by its spec and refuses any other.
func checkParams(spec ActionSpec, in map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for name := range in {
		known := false
		for _, p := range spec.Params {
			if p.Name == name {
				known = true
			}
		}
		if !known {
			return nil, fmt.Errorf("%s takes no parameter %q", spec.Type, name)
		}
	}
	for _, p := range spec.Params {
		v, present := in[p.Name]
		if v == nil {
			present = false
		}
		if !present {
			if p.Required {
				return nil, fmt.Errorf("%s is required", p.Label)
			}
			continue
		}
		switch p.Type {
		case ParamString, ParamText:
			s, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("%s must be text", p.Label)
			}
			s = strings.TrimSpace(s)
			n := utf8.RuneCountInString(s)
			if (p.Required && n == 0) || (p.Min > 0 && n < p.Min) || (p.Max > 0 && n > p.Max) {
				return nil, fmt.Errorf("%s must be %d to %d characters", p.Label, max(p.Min, boolInt(p.Required)), p.Max)
			}
			if p.Type == ParamString && strings.ContainsAny(s, "\r\n") {
				return nil, fmt.Errorf("%s must be one line", p.Label)
			}
			if n > 0 {
				out[p.Name] = s
			}
		case ParamInt:
			f, ok := toFloat(v)
			if !ok || f != math.Trunc(f) || int(f) < p.Min || (p.Max > 0 && int(f) > p.Max) {
				return nil, fmt.Errorf("%s must be a whole number from %d to %d", p.Label, p.Min, p.Max)
			}
			out[p.Name] = f
		case ParamUUID:
			s, _ := v.(string)
			id, err := uuid.Parse(strings.TrimSpace(s))
			if err != nil || id == uuid.Nil {
				return nil, fmt.Errorf("%s must be an id", p.Label)
			}
			out[p.Name] = id.String()
		case ParamUUIDList:
			list, ok := v.([]any)
			if !ok {
				return nil, fmt.Errorf("%s must be a list of ids", p.Label)
			}
			if p.Max > 0 && len(list) > p.Max {
				return nil, fmt.Errorf("%s takes at most %d", p.Label, p.Max)
			}
			ids := make([]any, 0, len(list))
			seen := map[uuid.UUID]bool{}
			for _, e := range list {
				s, _ := e.(string)
				id, err := uuid.Parse(strings.TrimSpace(s))
				if err != nil || id == uuid.Nil {
					return nil, fmt.Errorf("%s must be a list of ids", p.Label)
				}
				if !seen[id] {
					seen[id] = true
					ids = append(ids, id.String())
				}
			}
			if len(ids) > 0 {
				out[p.Name] = ids
			}
		case ParamEnum:
			s, _ := v.(string)
			if !slices.Contains(p.Enum, s) {
				return nil, fmt.Errorf("%s must be one of %s", p.Label, strings.Join(p.Enum, ", "))
			}
			out[p.Name] = s
		default:
			return nil, fmt.Errorf("%s has an unknown type", p.Label)
		}
	}
	return out, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
