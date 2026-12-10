// Package approvalflow is the general approval workflow engine (PRD Part D
// item 17).
//
// A request of some type (temporary access, a DLP exception, USB access, a
// driver, a configuration change, ...) is decided by the workspace's policy
// for that type: one or more stages in order, each with its own approvers.
// Within a stage the approvers act in parallel, and the stage is done when
// any one (or any K) of them has approved, or -- in an all-of stage -- when
// every named approver has. A stage can have an SLA: reminders go out while
// it waits, and when the SLA lapses an escalation approver (a fallback
// person or role) may complete the stage alone. A rejection always carries a
// reason and ends the request; the requester can resubmit, which files a new
// version linked to the old one. Every step is an event on the request's
// history. An emergency override, allowed only where the policy says so,
// lets one owner complete the remaining stages -- loudly audited and
// notified to every owner and admin.
//
// Two existing flows run through this engine rather than beside it: the
// two-person rule over tenant changes (internal/server/changeapproval) and
// the requests a person files from a device (api/approvals.go). Each keeps
// its own permission and step-up checks; the engine adds the stages on top.
// With no policy saved for a type, the default policy is today's rule
// exactly: one stage, one approval, by whoever the source flow admits
// (ApproverSource).
//
// This file is the pure part -- policies, matching approvers, evaluating a
// stage and the SLA clock -- with no database, so it is tested directly.
// service.go is the part that keeps rows.
package approvalflow

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Request types. The same list is the CHECK in 0520.
const (
	TypeTemporaryAccess  = "temporary_access"
	TypeDLPException     = "dlp_exception"
	TypeUSBAccess        = "usb_access"
	TypeDataTransfer     = "sensitive_data_transfer"
	TypePatch            = "patch"
	TypeDriver           = "driver"
	TypeFirmware         = "firmware"
	TypeConfigChange     = "configuration_change"
	TypeAdminPrivilege   = "administrative_privilege"
	TypeAutomationAction = "automation_action"
)

// Types is every request type in the order the console lists them.
var Types = []string{
	TypeTemporaryAccess, TypeDLPException, TypeUSBAccess, TypeDataTransfer,
	TypePatch, TypeDriver, TypeFirmware, TypeConfigChange, TypeAdminPrivilege,
	TypeAutomationAction,
}

// TypeLabel is a request type as the console names it.
func TypeLabel(t string) string {
	switch t {
	case TypeTemporaryAccess:
		return "Temporary access"
	case TypeDLPException:
		return "DLP exception"
	case TypeUSBAccess:
		return "USB access"
	case TypeDataTransfer:
		return "Sensitive data transfer"
	case TypePatch:
		return "Patch"
	case TypeDriver:
		return "Driver"
	case TypeFirmware:
		return "Firmware"
	case TypeConfigChange:
		return "Configuration change"
	case TypeAdminPrivilege:
		return "Administrative privilege"
	case TypeAutomationAction:
		return "Automation action"
	}
	return t
}

// ValidType reports whether t is a request type.
func ValidType(t string) bool {
	for _, x := range Types {
		if x == t {
			return true
		}
	}
	return false
}

// Approver kinds.
const (
	// ApproverRole is anyone with that built-in role (owner, admin,
	// analyst, auditor).
	ApproverRole = "role"
	// ApproverGroup is any member of that SCIM group, named by display
	// name or id.
	ApproverGroup = "group"
	// ApproverDepartment is anyone whose department is that one.
	ApproverDepartment = "department"
	// ApproverUser is one person, by id or email.
	ApproverUser = "user"
	// ApproverSource is "whoever the source flow already admits": the
	// change-approval rules for a change, approval.decide for an endpoint
	// request, owners and admins for a native one. It is what the default
	// policy uses, so an untouched workspace behaves exactly as before.
	ApproverSource = "source"
)

// Stage modes.
const (
	// ModeAny: the stage is done when MinApprovals different people, each
	// matching any approver entry, have approved (any-of N).
	ModeAny = "any"
	// ModeAll: the stage is done when every approver entry has been
	// matched by a different person's approval (all-of N).
	ModeAll = "all"
)

// Limits on a policy.
const (
	MaxStages        = 5
	MaxApprovers     = 20
	MaxMinApprovals  = 10
	MaxSLAHours      = 720
	MaxExpiryHours   = 720
	DefaultExpiry    = 72 * time.Hour
	MinEmergencyNote = 20
)

// Approver is one entry in a stage.
type Approver struct {
	Kind  string `json:"kind"`
	Value string `json:"value,omitempty"`
}

// String is the approver as the console names it.
func (a Approver) String() string {
	switch a.Kind {
	case ApproverSource:
		return "the usual approvers"
	case ApproverRole:
		return "any " + a.Value
	case ApproverGroup:
		return "group " + a.Value
	case ApproverDepartment:
		return "department " + a.Value
	case ApproverUser:
		return a.Value
	}
	return a.Kind + ":" + a.Value
}

// Stage is one level of a policy.
type Stage struct {
	Name         string     `json:"name"`
	Mode         string     `json:"mode"`
	MinApprovals int        `json:"min_approvals,omitempty"`
	Approvers    []Approver `json:"approvers"`
	// SLAHours is how long the stage may wait before it is overdue; 0 is
	// no SLA. ReminderHours is how often the waiting approvers are
	// reminded; 0 is never.
	SLAHours      int `json:"sla_hours,omitempty"`
	ReminderHours int `json:"reminder_hours,omitempty"`
	// EscalateTo is who may complete the stage alone once its SLA has
	// lapsed. Nil: an overdue stage is flagged and its approvers told, but
	// nobody new is added.
	EscalateTo *Approver `json:"escalate_to,omitempty"`
}

// Need is how many approvals an any-of stage needs.
func (s Stage) Need() int {
	if s.Mode == ModeAll {
		return len(s.Approvers)
	}
	if s.MinApprovals < 1 {
		return 1
	}
	return s.MinApprovals
}

// Policy is a workspace's rule for one request type.
type Policy struct {
	RequestType string  `json:"request_type"`
	Stages      []Stage `json:"stages"`
	// AllowEmergency lets an owner override the remaining stages of a
	// pending request, with a reason, step-up, and a notice to every owner
	// and admin. Off unless a policy turns it on.
	AllowEmergency bool `json:"allow_emergency"`
	// ExpiryHours is how long a request may wait in all; 0 is the source
	// flow's own window (72 hours for a native request).
	ExpiryHours int `json:"expiry_hours,omitempty"`
	// Default is true for a policy nobody saved. Not stored.
	Default bool `json:"default,omitempty"`
	// Version is the saved version (0 for the default). Not part of the
	// definition; filled on reads.
	Version int `json:"version,omitempty"`
}

// DefaultPolicy is the rule for a type nobody configured: one stage, one
// approval, by whoever the source flow admits. This is what keeps existing
// two-person and endpoint-request behaviour unchanged.
func DefaultPolicy(requestType string) Policy {
	return Policy{
		RequestType: requestType,
		Stages: []Stage{{
			Name: "Approval", Mode: ModeAny, MinApprovals: 1,
			Approvers: []Approver{{Kind: ApproverSource}},
		}},
		Default: true,
	}
}

// IsDefaultRule reports whether p decides exactly as the default does: one
// any-of-one stage of source approvers, no SLA, no emergency. Such a policy
// is still recorded, but never holds anything up.
func (p Policy) IsDefaultRule() bool {
	if len(p.Stages) != 1 || p.AllowEmergency {
		return false
	}
	s := p.Stages[0]
	return s.Need() == 1 && len(s.Approvers) == 1 && s.Approvers[0].Kind == ApproverSource &&
		s.SLAHours == 0 && s.EscalateTo == nil
}

// ErrInvalidPolicy is wrapped by Validate's errors.
var ErrInvalidPolicy = errors.New("approvalflow: invalid policy")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidPolicy, fmt.Sprintf(format, a...))
}

var builtinRoles = map[string]bool{"owner": true, "admin": true, "analyst": true, "auditor": true}

func validApprover(a Approver, where string) error {
	a.Value = strings.TrimSpace(a.Value)
	switch a.Kind {
	case ApproverSource:
		return nil
	case ApproverRole:
		if !builtinRoles[strings.ToLower(a.Value)] {
			return invalid("%s: role must be owner, admin, analyst or auditor", where)
		}
	case ApproverGroup, ApproverDepartment, ApproverUser:
		if a.Value == "" || len(a.Value) > 200 {
			return invalid("%s: a %s approver needs a name of 1 to 200 characters", where, a.Kind)
		}
	default:
		return invalid("%s: unknown approver kind %q", where, a.Kind)
	}
	return nil
}

// Validate checks a policy before it is saved.
func Validate(p Policy) error {
	if !ValidType(p.RequestType) {
		return invalid("unknown request type %q", p.RequestType)
	}
	if len(p.Stages) < 1 || len(p.Stages) > MaxStages {
		return invalid("a policy has 1 to %d stages", MaxStages)
	}
	if p.ExpiryHours < 0 || p.ExpiryHours > MaxExpiryHours {
		return invalid("expiry must be 0 to %d hours", MaxExpiryHours)
	}
	for i, s := range p.Stages {
		where := fmt.Sprintf("stage %d", i+1)
		if len(strings.TrimSpace(s.Name)) > 100 {
			return invalid("%s: name is too long", where)
		}
		if s.Mode != ModeAny && s.Mode != ModeAll {
			return invalid("%s: mode must be any or all", where)
		}
		if len(s.Approvers) < 1 || len(s.Approvers) > MaxApprovers {
			return invalid("%s: 1 to %d approvers", where, MaxApprovers)
		}
		if s.Mode == ModeAll && s.MinApprovals != 0 && s.MinApprovals != len(s.Approvers) {
			return invalid("%s: an all-of stage needs every approver; leave the count empty", where)
		}
		if s.Mode == ModeAny && (s.MinApprovals < 0 || s.MinApprovals > MaxMinApprovals) {
			return invalid("%s: an any-of stage needs 1 to %d approvals", where, MaxMinApprovals)
		}
		for j, a := range s.Approvers {
			if err := validApprover(a, fmt.Sprintf("%s approver %d", where, j+1)); err != nil {
				return err
			}
		}
		if s.SLAHours < 0 || s.SLAHours > MaxSLAHours {
			return invalid("%s: SLA must be 0 to %d hours", where, MaxSLAHours)
		}
		if s.ReminderHours < 0 || s.ReminderHours > MaxSLAHours {
			return invalid("%s: reminders must be 0 to %d hours apart", where, MaxSLAHours)
		}
		if s.EscalateTo != nil {
			if s.SLAHours == 0 {
				return invalid("%s: escalation needs an SLA to lapse", where)
			}
			if s.EscalateTo.Kind == ApproverSource {
				return invalid("%s: escalate to a named role, group, department or person", where)
			}
			if err := validApprover(*s.EscalateTo, where+" escalation"); err != nil {
				return err
			}
		}
	}
	return nil
}

// Person is someone who might approve, as the engine sees them.
type Person struct {
	UserID     uuid.UUID
	Email      string
	Role       string
	Department string
	// Groups are the SCIM groups the person is in, by lower-cased display
	// name and by id.
	Groups []string
	// SourceAdmits is whether the source flow admits this person, which is
	// what an ApproverSource entry means. For a change or an endpoint
	// request the source's own handler has already checked who may decide,
	// so the engine is told true; for a native or automation request it is
	// "an owner or admin" (sourceAdmits in service.go).
	SourceAdmits bool
}

// Matches reports whether p is covered by approver a.
func Matches(a Approver, p Person) bool {
	v := strings.TrimSpace(a.Value)
	switch a.Kind {
	case ApproverSource:
		return p.SourceAdmits
	case ApproverRole:
		return p.Role != "" && strings.EqualFold(p.Role, v)
	case ApproverDepartment:
		return p.Department != "" && strings.EqualFold(strings.TrimSpace(p.Department), v)
	case ApproverUser:
		return (p.UserID != uuid.Nil && strings.EqualFold(p.UserID.String(), v)) ||
			(p.Email != "" && strings.EqualFold(p.Email, v))
	case ApproverGroup:
		lv := strings.ToLower(v)
		for _, g := range p.Groups {
			if g == lv {
				return true
			}
		}
	}
	return false
}

// Approval is one recorded approval within a stage.
type Approval struct {
	UserID uuid.UUID
	// Slot is the approver entry it filled (all-of stages), or the first
	// entry the person matched (any-of).
	Slot int
	// Escalated: given as the stage's escalation approver after the SLA
	// lapsed; it completes the stage alone.
	Escalated bool
}

// Satisfied reports whether a stage's approvals complete it.
func (s Stage) Satisfied(got []Approval) bool {
	people := map[uuid.UUID]bool{}
	slots := map[int]bool{}
	for _, a := range got {
		if a.Escalated {
			return true
		}
		people[a.UserID] = true
		slots[a.Slot] = true
	}
	if s.Mode == ModeAll {
		for i := range s.Approvers {
			if !slots[i] {
				return false
			}
		}
		return true
	}
	return len(people) >= s.Need()
}

// ErrNotEligible is a person no approver entry of the stage covers.
var ErrNotEligible = errors.New("approvalflow: you are not an approver for this stage")

// ErrAlreadyApproved is a second approval by the same person in a stage.
var ErrAlreadyApproved = errors.New("approvalflow: you have already approved this stage")

// Place finds where p's approval goes in stage s given the approvals it
// already has: the first unfilled entry they match (all-of), the first
// entry they match (any-of), or -- once the SLA has lapsed -- the
// escalation approver. It refuses someone who already approved the stage.
func (s Stage) Place(p Person, got []Approval, escalationOpen bool) (Approval, error) {
	filled := map[int]bool{}
	for _, a := range got {
		if a.UserID == p.UserID {
			return Approval{}, ErrAlreadyApproved
		}
		filled[a.Slot] = true
	}
	for i, a := range s.Approvers {
		if s.Mode == ModeAll && filled[i] {
			continue
		}
		if Matches(a, p) {
			return Approval{UserID: p.UserID, Slot: i}, nil
		}
	}
	if escalationOpen && s.EscalateTo != nil && Matches(*s.EscalateTo, p) {
		return Approval{UserID: p.UserID, Slot: -1, Escalated: true}, nil
	}
	return Approval{}, ErrNotEligible
}

// Covers reports whether p could approve stage s at all (ignoring who has
// already approved) -- what the inbox uses to say "waiting for you".
func (s Stage) Covers(p Person, escalationOpen bool) bool {
	for _, a := range s.Approvers {
		if Matches(a, p) {
			return true
		}
	}
	return escalationOpen && s.EscalateTo != nil && Matches(*s.EscalateTo, p)
}

// Deadline is when a stage entered at entered becomes overdue; ok is false
// for a stage with no SLA.
func (s Stage) Deadline(entered time.Time) (time.Time, bool) {
	if s.SLAHours <= 0 {
		return time.Time{}, false
	}
	return entered.Add(time.Duration(s.SLAHours) * time.Hour), true
}

// ReminderDue reports whether the stage's approvers are owed a reminder at
// now: every ReminderHours since the stage started, counted from the last
// reminder sent.
func (s Stage) ReminderDue(entered time.Time, lastReminder *time.Time, now time.Time) bool {
	if s.ReminderHours <= 0 {
		return false
	}
	from := entered
	if lastReminder != nil && lastReminder.After(from) {
		from = *lastReminder
	}
	return !now.Before(from.Add(time.Duration(s.ReminderHours) * time.Hour))
}

// Overdue reports whether the stage's SLA has lapsed at now.
func (s Stage) Overdue(entered, now time.Time) bool {
	d, ok := s.Deadline(entered)
	return ok && !now.Before(d)
}

// ChangeRequestType is the request type a two-person change action runs
// under: the policy a workspace saves for that type governs it.
func ChangeRequestType(action string) string {
	switch action {
	case "role.grant_admin", "access.jit":
		// A just-in-time grant (access.jit, api/jit.go) is an
		// administrative privilege for a while: the workspace's policy for
		// that type -- its stages and SLA -- governs it, not the generic
		// configuration-change one.
		return TypeAdminPrivilege
	case "breakglass.activate", "remote.unattended":
		return TypeTemporaryAccess
	case "patch.expedite":
		return TypePatch
	}
	return TypeConfigChange
}

// EndpointRequestType is the request type of a request a person filed from
// a device: an exception for a USB or Bluetooth block is USB access (device
// access), any other exception a DLP exception, and a request to go ahead
// with one transfer a sensitive data transfer.
func EndpointRequestType(kind, channel string) string {
	if kind == "exception" {
		switch strings.ToLower(channel) {
		case "usb", "bluetooth":
			return TypeUSBAccess
		}
		return TypeDLPException
	}
	return TypeDataTransfer
}

// Expiry is how long a request under p may wait, given the source's own
// window (0 for none).
func (p Policy) Expiry(sourceWindow time.Duration) time.Duration {
	if p.ExpiryHours > 0 {
		return time.Duration(p.ExpiryHours) * time.Hour
	}
	if sourceWindow > 0 {
		return sourceWindow
	}
	return DefaultExpiry
}
