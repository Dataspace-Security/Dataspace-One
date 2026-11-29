package compliance

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// DraftBreachNotification writes a plain-text starting point for the
// regulator-facing report a severe incident may require (DPDP s.8(5), for
// instance) -- docs/features/09-compliance-governance.md's own "Automated
// breach-notification drafting" gap: "the audit trail and risk score
// already hold everything such a draft would need."
//
// Deliberately a draft, not a filing. This product does not know a
// regulator's statutory deadline, does not know how many Data Principals a
// match actually touched (that needs a lookup outside what an incident
// record holds), and sends nothing to anyone. It pre-fills every fact
// already in the database and leaves every fact it cannot know as a field
// for a human to complete -- the same restraint catalogue.go's own s.8(5)
// note already states: "Whether a notification was actually sent within
// the statutory period is outside this product."
//
// deviceHostname is the incident device's name as the fleet knows it; empty
// when the device is unknown or gone, and then the draft falls back to its id.
func DraftBreachNotification(w io.Writer, tenant store.Tenant, incident store.Incident,
	deviceHostname string, events []store.Event, audit []store.AuditEntry, generatedAt time.Time,
) error {
	e := &errWriter{w: w}

	e.printf("DRAFT DATA BREACH NOTIFICATION -- NOT A FINAL SUBMISSION\n")
	e.printf("Generated %s by DSS ONE.\n", generatedAt.UTC().Format(time.RFC1123))
	e.printf("This is a starting point, not legal advice. Review and complete every\n")
	e.printf("[TO COMPLETE] field with legal or compliance counsel before this is sent to\n")
	e.printf("a regulator or an affected Data Principal. This product records what its own\n")
	e.printf("telemetry observed; it does not decide whether, when, or how a notification\n")
	e.printf("is legally required.\n\n")

	e.printf("ORGANISATION\n")
	e.printf("%s (%s)\n\n", tenant.Name, tenant.Slug)

	e.printf("INCIDENT\n")
	e.printf("ID:             %s\n", incident.ID)
	e.printf("Severity:       %s\n", incident.Severity)
	e.printf("Status:         %s\n", incident.Status)
	e.printf("Risk score:     %d\n", incident.RiskScore)
	e.printf("First observed: %s\n", incident.FirstSeen.UTC().Format(time.RFC1123))
	e.printf("Last observed:  %s\n", incident.LastSeen.UTC().Format(time.RFC1123))
	e.printf("Events:         %d\n\n", incident.EventCount)

	e.printf("WHAT WAS DETECTED\n")
	e.writeDetected(events)
	e.printf("\n")

	e.printf("WHO WAS INVOLVED\n")
	e.printf("Reported actor: %s\n", orNotRecorded(incident.UserRef))
	e.printf("Channel:        %s\n", orNotRecorded(incident.Channel))
	switch {
	case incident.DeviceID != nil && deviceHostname != "":
		e.printf("Device:         %s (id %s)\n", deviceHostname, *incident.DeviceID)
	case incident.DeviceID != nil:
		e.printf("Device:         %s (hostname not known)\n", *incident.DeviceID)
	default:
		e.printf("Device:         not recorded\n")
	}
	if incident.AssignedEmail != "" {
		e.printf("Assigned to:    %s\n", incident.AssignedEmail)
	} else {
		e.printf("Assigned to:    unassigned\n")
	}
	e.printf("\n")

	e.printf("RESPONSE TAKEN\n")
	if incident.ResolvedEmail != "" && incident.ResolvedAt != nil {
		e.printf("Resolved by %s on %s\n", incident.ResolvedEmail, incident.ResolvedAt.UTC().Format(time.RFC1123))
		if incident.Resolution != nil {
			e.printf("Resolution: %s\n", *incident.Resolution)
		}
	} else {
		e.printf("Not yet resolved.\n")
	}
	if incident.EscalatedAt != nil {
		e.printf("Escalated on %s: still open past its internal response target.\n",
			incident.EscalatedAt.UTC().Format(time.RFC1123))
	}
	e.printf("\n")

	e.printf("TIMELINE (this deployment's own audit log; not a substitute for the\n")
	e.printf("regulator's own chronology requirements)\n")
	if len(audit) == 0 {
		e.printf("No audit entries recorded against this incident.\n")
	}
	for _, a := range audit {
		actor := a.ActorEmail
		if actor == "" {
			actor = "system"
		}
		e.printf("%s  %-16s  %s\n", a.OccurredAt.UTC().Format(time.RFC3339), a.Action, actor)
	}
	e.printf("\n")

	e.printf("FIELDS TO COMPLETE BEFORE SENDING\n")
	e.printf("[ ] Applicable regulation(s) and notification deadline: [TO COMPLETE]\n")
	e.printf("[ ] Number of Data Principals affected: [TO COMPLETE]\n")
	e.printf("[ ] Categories of personal data involved: [TO COMPLETE]\n")
	e.printf("[ ] Board / regulator notified on: [TO COMPLETE]\n")
	e.printf("[ ] Affected Data Principals notified on: [TO COMPLETE]\n")
	e.printf("[ ] Remedial steps taken or planned: [TO COMPLETE]\n")

	return e.err
}

func orNotRecorded(s string) string {
	if s == "" {
		return "not recorded"
	}
	return s
}

// writeDetected aggregates every event's match summary into one count per
// detector, and the distinct labels seen, rather than listing every event
// individually -- a notification's reader wants "412 Aadhaar numbers, one
// RESTRICTED file", not a per-event repetition of the same detector.
func (e *errWriter) writeDetected(events []store.Event) {
	counts := map[string]int{}
	eventsWith := map[string]int{}
	labels := map[string]bool{}
	for _, ev := range events {
		if ev.Label != "" {
			labels[ev.Label] = true
		}
		for d, n := range decodeStoredMatches(ev.Matches) {
			counts[d] += n
			eventsWith[d]++
		}
	}

	if len(counts) == 0 {
		e.printf("No detector matches recorded on this incident's events.\n")
	} else {
		detectors := make([]string, 0, len(counts))
		for d := range counts {
			detectors = append(detectors, d)
		}
		sort.Strings(detectors)
		for _, d := range detectors {
			e.printf("%-20s %d match(es) across %d event(s)\n", d, counts[d], eventsWith[d])
		}
	}

	if len(labels) > 0 {
		labelList := make([]string, 0, len(labels))
		for l := range labels {
			labelList = append(labelList, l)
		}
		sort.Strings(labelList)
		e.printf("Labels: %v\n", labelList)
	}
}

// decodeStoredMatches reads events.matches in the form ingest stores it --
// an object keyed by detector, {"aadhaar":{"count":412,"confidence":0.98}}
// (ingest.encodeMatches; store/replay.go reads it the same way). The array
// form ([]protocol.MatchSummary, what an agent sends) is accepted too, for
// any row written before ingest flattened it. Anything else reads as no
// matches rather than failing the whole draft.
func decodeStoredMatches(raw json.RawMessage) map[string]int {
	out := map[string]int{}
	if len(raw) == 0 {
		return out
	}
	var byDetector map[string]struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(raw, &byDetector); err == nil {
		for d, m := range byDetector {
			if d != "" && m.Count > 0 {
				out[d] += m.Count
			}
		}
		return out
	}
	var list []protocol.MatchSummary
	if err := json.Unmarshal(raw, &list); err == nil {
		for _, m := range list {
			if m.Detector != "" && m.Count > 0 {
				out[m.Detector] += m.Count
			}
		}
	}
	return out
}

// errWriter mirrors encoding/csv.Writer's own pattern: keep writing, keep
// only the first error, and let the caller check once at the end rather
// than after every line.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err != nil {
		return
	}
	_, e.err = fmt.Fprintf(e.w, format, args...)
}
