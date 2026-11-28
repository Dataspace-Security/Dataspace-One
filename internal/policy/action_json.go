package policy

import (
	"bytes"
	"encoding/json"
)

// UnmarshalJSON reads an Action, defaulting CreateIncident from the verdict
// when the document does not mention it.
//
// CreateIncident is whether a match of the policy opens an incident. The
// server reads it from the bundle an event names (internal/server/ingest),
// never from anything the agent reports, and only for a bundle published
// after migration 0124; otherwise the verdict rule (OpensIncidentByDefault)
// decides, as it always did.
//
// Every document the server has ever written carries create_incident (the
// field has no omitempty), so this changes nothing about reading stored
// policies or bundles. It exists for what arrives from outside: an API
// client or a policies-as-code file that leaves the field out gets the
// verdict's default -- an incident for warn and stronger, none for allow or
// log -- rather than a silent false that would stop a new block rule from
// opening anything.
func (a *Action) UnmarshalJSON(b []byte) error {
	if bytes.Equal(bytes.TrimSpace(b), []byte("null")) {
		return nil // what encoding/json itself does with a null object
	}
	type plain Action
	p := plain(*a)
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	var probe struct {
		CreateIncident *bool `json:"create_incident"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return err
	}
	if probe.CreateIncident == nil {
		p.CreateIncident = p.Verdict.OpensIncidentByDefault()
	}
	*a = Action(p)
	return nil
}
