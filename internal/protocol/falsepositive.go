package protocol

// FalsePositiveReport is what the agent posts when the person who was
// stopped or warned by a policy says it got it wrong ("Report as false
// positive" on the message). It is about one event, not about the person:
// the event's own id, the policy that decided it, and the person's optional
// comment. No content, no file name, no destination -- the event already
// carries what the control plane is allowed to know about those.
type FalsePositiveReport struct {
	// EventID is the client-generated id of the event the agent recorded
	// for the decision (Event.EventID). The control plane may receive the
	// report before the event itself, and links them when it arrives.
	EventID string `json:"event_id"`
	// PolicyID is the policy that decided, so the report counts towards
	// tuning it even before the event is ingested.
	PolicyID string `json:"policy_id,omitempty"`
	// Comment is the person's own words, optional, at most
	// MaxFalsePositiveCommentChars characters.
	Comment string `json:"comment,omitempty"`
}

// MaxFalsePositiveCommentChars bounds FalsePositiveReport.Comment, in
// characters. The browser host checks it first; the control plane checks it
// again.
const MaxFalsePositiveCommentChars = 500

// FalsePositiveReportResponse answers a report. Duplicate is true when this
// event had already been reported; the first report's comment stands.
type FalsePositiveReportResponse struct {
	Duplicate bool `json:"duplicate"`
}
