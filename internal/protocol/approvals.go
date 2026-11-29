package protocol

import "time"

// Approval statuses, mirrored from the server's store package. Duplicated
// rather than shared because protocol is what draws the line between the two
// processes: nothing in the agent should import the server's storage layer to
// learn three string constants, the same reason CommandKindQuery lives here
// rather than being read off store.Command.Kind.
const (
	ApprovalStatusPending  = "pending"
	ApprovalStatusApproved = "approved"
	ApprovalStatusDenied   = "denied"
	// ApprovalStatusExpired is a request nobody decided in time. The
	// operation stays held; the agent treats it as not approved.
	ApprovalStatusExpired = "expired"
)

// ApprovalRequest is what the agent posts to file a remote-approval request
// for one browser/AI-prompt operation an `approve` policy stopped.
type ApprovalRequest struct {
	// DedupeKey identifies the content being asked about -- the same hash the
	// agent's own local cache keys on, so a retry of the identical prompt
	// finds (and only ever refreshes) the request already filed rather than
	// piling up a duplicate. See internal/agent/browser/approvals.go.
	DedupeKey string `json:"dedupe_key"`
	// Channel is always ai_prompt or browser_upload today -- the only
	// channels with a synchronous caller to eventually answer. Carried
	// explicitly rather than assumed so the server-side record says what
	// actually asked, not what the feature happened to support when it was
	// written.
	Channel   string `json:"channel"`
	ActorUser string `json:"actor_user,omitempty"`
	// Message is the policy's own Action.Message, or a default -- what an
	// approver sees when deciding. Never the prompt or upload content itself:
	// an approval queue is not an evidence viewer, and nothing about this
	// endpoint's authorization model was built to gate access to matched
	// content the way the evidence endpoints are.
	Message string `json:"message"`

	// Kind is ApprovalKindApproval (or empty, the same thing) for an
	// approve verdict's request, or ApprovalKindException for a person who
	// was stopped asking for an exception to the policy that stopped them.
	Kind string `json:"kind,omitempty"`
	// Reason and Duration are an exception request's: why the person needs
	// it, in their words, and how long for (ExceptionDuration*). PolicyID is
	// the policy it is an exception to.
	Reason   string `json:"reason,omitempty"`
	Duration string `json:"duration,omitempty"`
	PolicyID string `json:"policy_id,omitempty"`
	// Destination is the host the stopped operation was going to, so an
	// approver can narrow the exception to it. A hostname, never a URL.
	Destination string `json:"destination,omitempty"`
	// EventID is the id of the event the agent recorded when the person was
	// stopped (Event.EventID), so the approver sees the file, detections and
	// risk that event carries. Empty when nothing was recorded.
	EventID string `json:"event_id,omitempty"`
	// Operation is the stopped operation (collector.Op*: upload, paste_out,
	// ...), so a single-use grant approved for an upload is not spent by a
	// paste on the same channel. Empty from an older agent: any operation.
	Operation string `json:"operation,omitempty"`
}

// Request kinds.
const (
	ApprovalKindApproval  = "approval"
	ApprovalKindException = "exception"
)

// The time boxes a person can ask for. A closed set rather than a number:
// "an hour, a day, a week" is what the prompt offers and what an approver
// can reason about, and anything longer is a policy change, not an
// exception.
const (
	ExceptionDurationHour = "1h"
	ExceptionDurationDay  = "1d"
	ExceptionDurationWeek = "1w"
)

// ValidExceptionDuration reports whether d is one of the offered time boxes.
func ValidExceptionDuration(d string) bool {
	switch d {
	case ExceptionDurationHour, ExceptionDurationDay, ExceptionDurationWeek:
		return true
	}
	return false
}

// Bounds on an exception request's reason, shared by the agent (which
// refuses before filing) and the server (which refuses regardless).
const (
	MinExceptionReasonChars = 8
	MaxExceptionReasonBytes = 1000
)

// ApprovalStatusResponse answers both the create call and the status poll --
// the same shape either way, because filing a request and checking on it are
// the same question asked at two different times.
type ApprovalStatusResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	// Note is the approver's own comment, when they left one. Empty while
	// Status is pending.
	Note string `json:"note,omitempty"`
}

// ExceptionDurationOf is the length of a time box, or zero for one that is
// not offered.
func ExceptionDurationOf(d string) time.Duration {
	switch d {
	case ExceptionDurationHour:
		return time.Hour
	case ExceptionDurationDay:
		return 24 * time.Hour
	case ExceptionDurationWeek:
		return 7 * 24 * time.Hour
	}
	return 0
}

// MaxDestinationBytes bounds an exception request's destination: a DNS name
// is at most 253 characters.
const MaxDestinationBytes = 253
