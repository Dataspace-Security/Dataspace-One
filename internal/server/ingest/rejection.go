package ingest

import "errors"

// Why an event was refused, in two forms.
//
// A rejected event is a permanently lost event: the acknowledgement tells the
// agent to drop it from its spool, and nothing ever sends it again. That makes
// the rejection rate the number an operator most wants a series on -- a fleet
// and a control plane that stop agreeing about the protocol look, from every
// other metric, exactly like a fleet that is working.
//
// Which is why the reason exists twice. The message is for the agent's log and
// the operator's eyes and may quote what was sent; the code is a closed set and
// is the only one of the two that is ever allowed near a metric label. Two of
// the messages below interpolate an agent-supplied string, and one endpoint
// sending a million distinct channel names would otherwise mint a million time
// series on a scrape endpoint nobody is authenticating to.
//
// The metrics registry does not catch that on its own. It refuses tenant-ish
// label names and id-shaped values -- a disclosure guard -- and an unbounded
// free-text label passes it cleanly.

// Reason codes. Closed set, safe as a label, and stable: an operator's alert is
// written against these strings, so renaming one silently retires their alert.
const (
	ReasonBadEventID      = "bad_event_id"
	ReasonDeviceMismatch  = "device_mismatch"
	ReasonNoTimestamp     = "no_timestamp"
	ReasonFutureTimestamp = "future_timestamp"
	ReasonStaleTimestamp  = "stale_timestamp"
	ReasonUnknownChannel  = "unknown_channel"
	ReasonUnknownVerdict  = "unknown_verdict"
	ReasonPathTooLong     = "path_too_long"
	ReasonEvidenceTooBig  = "evidence_too_big"
	ReasonTooManyMatches  = "too_many_matches"
	ReasonNegativeSize    = "negative_size"
	ReasonEncodeFailed    = "encode_failed"
	// ReasonUnknown is the fallback for an error that is not a *Rejection. It
	// exists so the counter can never be handed an arbitrary string, and a
	// non-zero value here means a rejection path was added without a code.
	ReasonUnknown = "unknown"
)

// Reasons is every code this package can emit, for the test that checks the set
// stays closed and for anyone documenting the metric.
var Reasons = []string{
	ReasonBadEventID, ReasonDeviceMismatch, ReasonNoTimestamp,
	ReasonFutureTimestamp, ReasonStaleTimestamp, ReasonUnknownChannel,
	ReasonUnknownVerdict, ReasonPathTooLong, ReasonEvidenceTooBig,
	ReasonTooManyMatches, ReasonNegativeSize, ReasonEncodeFailed,
	ReasonUnknown,
}

// Rejection is one refused event.
type Rejection struct {
	// Code is from the closed set above. Safe as a metric label.
	Code string
	// Message is what the agent is told. May quote agent input, so it must not
	// reach a label.
	Message string
}

func (r *Rejection) Error() string { return r.Message }

// reject builds a rejection.
func reject(code, message string) error { return &Rejection{Code: code, Message: message} }

// reasonOf extracts the code from an error, defaulting to ReasonUnknown.
//
// Deliberately never falls back to err.Error(): the whole point of the split is
// that no error string reaches a label, and a helper that "helpfully" used the
// message when it could not find a code would undo it at the first new
// rejection path somebody adds.
func reasonOf(err error) string {
	var r *Rejection
	if errors.As(err, &r) {
		return r.Code
	}
	return ReasonUnknown
}
