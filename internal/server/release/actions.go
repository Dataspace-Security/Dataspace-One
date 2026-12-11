package release

// Action is something a person does to a release, in one vocabulary for all
// three engines.
type Action string

const (
	ActionPromote  Action = "promote"
	ActionPause    Action = "pause"
	ActionResume   Action = "resume"
	ActionRollback Action = "rollback"
)

// ValidAction reports whether a names an action.
func ValidAction(a Action) bool {
	switch a {
	case ActionPromote, ActionPause, ActionResume, ActionRollback:
		return true
	}
	return false
}

// EngineAction is the verb the release's own engine knows the action by, and
// whether that engine does it at all. The shared actions are delegated to
// the engines' existing endpoints, so their permissions, gates, two-person
// rules and audit trails apply unchanged; nothing here is a second code path.
//
//	policy bundle: promote, pause, resume, rollback
//	agent update:  promote, rollback (no pause yet: plan item 9)
//	patch:         promote (advance), pause, resume (rolling back installed
//	               patches is a recovery on the Patches page, not a release action)
func EngineAction(t Type, a Action) (verb string, ok bool) {
	switch t {
	case TypePolicy:
		if ValidAction(a) {
			return string(a), true
		}
	case TypeAgent:
		switch a {
		case ActionPromote, ActionRollback:
			return string(a), true
		}
	case TypePatch:
		switch a {
		case ActionPromote:
			return "advance", true
		case ActionPause, ActionResume:
			return string(a), true
		}
	}
	return "", false
}

// Allowed lists the actions a release can take now: what its engine does at
// all, narrowed by its status. A finished or stopped release takes none; a
// paused one can only resume or roll back; a moving one cannot resume.
func (r Release) Allowed() []Action {
	var out []Action
	for _, a := range []Action{ActionPromote, ActionPause, ActionResume, ActionRollback} {
		if _, ok := EngineAction(r.Type, a); !ok {
			continue
		}
		switch r.Status {
		case StatusRolling, StatusHeld:
			if a == ActionResume {
				continue
			}
			if a == ActionPromote && r.Ring >= MaxRing {
				continue
			}
		case StatusPaused:
			if a != ActionResume && a != ActionRollback {
				continue
			}
		default:
			continue
		}
		out = append(out, a)
	}
	return out
}
