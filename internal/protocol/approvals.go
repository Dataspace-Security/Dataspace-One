package protocol

// Approval statuses, mirrored from the server's store package. Duplicated
// rather than shared because protocol is what draws the line between the two
// processes: nothing in the agent should import the server's storage layer to
// learn three string constants, the same reason CommandKindQuery lives here
// rather than being read off store.Command.Kind.
const (
	ApprovalStatusPending  = "pending"
	ApprovalStatusApproved = "approved"
	ApprovalStatusDenied   = "denied"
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
}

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
