package browser

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// Approval statuses, mirrored from protocol.ApprovalStatus* the same reason
// this package duplicates the browser wire Reason codes rather than sharing
// them with anything server-side: this package must not import the
// control-plane protocol, and three string constants are cheaper to
// duplicate than that import is to justify.
const (
	approvalStatusPending  = "pending"
	approvalStatusApproved = "approved"
	approvalStatusDenied   = "denied"
)

// ApprovalCacheTTL bounds how long a decided outcome -- or an unanswered ask
// -- is remembered locally before the same content is asked about again.
//
// Mirrors the server's own choice not to let a decided request's dedupe key
// survive its decision (internal/server/store/migrations/0032_approval_requests.sql):
// an approval from a while ago is not standing permission forever, and an
// agent that cached one indefinitely would disagree with the server the
// moment somebody asks again.
const ApprovalCacheTTL = 5 * time.Minute

// MaxPendingApprovalFilings bounds the queue of requests waiting to be
// handed to the control plane. The same admission-control principle
// MaxInFlight and MaxPendingPrompts apply elsewhere in this package: a page
// that fires many approve-gated operations must not be able to pin
// unbounded work here, and a full queue is not a reason to let an operation
// through -- see fileApproval.
const MaxPendingApprovalFilings = 32

// ApprovalFiling is one request waiting to be handed to the control plane.
// Carries only what CreateApprovalRequest needs -- no content, the same
// restriction obs.Inline is under everywhere else in this package: an
// approval queue is not an evidence viewer.
type ApprovalFiling struct {
	DedupeKey string
	Channel   string
	ActorUser string
	Message   string

	// Kind, Reason, Duration and PolicyID are set on an exception request
	// (see exceptions.go) and empty on an approve verdict's request.
	Kind     string
	Reason   string
	Duration string
	PolicyID string
	// Destination is the host an exception would be to, so the approver can
	// narrow it there.
	Destination string
	// EventID is the event recorded when the person was stopped, so the
	// approver sees that event's file, detections and risk. Empty when the
	// prompt recorded nothing.
	EventID string
	// Operation is the stopped operation (collector.Op*), so a single-use
	// grant is spent only on the same kind of operation.
	Operation string
}

// filingOutcome is what fileApproval did with a filing.
type filingOutcome int

const (
	filingQueued filingOutcome = iota // new, and handed to the background loop
	filingKnown                       // already filed or decided within ApprovalCacheTTL
	filingFull                        // new, but the queue was full
)

// approvalState is what the agent currently believes about one dedupe key.
type approvalState struct {
	// requestID is empty until a filing succeeds -- see fileApproval and
	// NoteApprovalFiled.
	requestID string
	status    string
	// note is the approver's comment on a decision, passed on to the person
	// who was waiting for it. Empty while pending and when none was left.
	note      string
	expiresAt time.Time
}

// approvalDedupeKey identifies the content an approve policy is asking
// about and the person asking, not the request that asked -- the same
// content pasted again, from a different click, must land on the same key so
// a decision on it is honoured. Never the time.
//
// The person is part of it: an approver decides that this user may send
// this, not that anyone at the machine may. A system agent serves every
// signed-in user through one socket, so without the user a decision on one
// person's request would let a second person on the same machine send the
// same content with nobody asked. obs.Actor.User is the connection's
// account where the listener identified it (peer.go), else the agent's
// default, as before.
func approvalDedupeKey(obs collector.Observation) string {
	h := sha256.New()
	h.Write([]byte(obs.Actor.User))
	h.Write([]byte{0})
	h.Write([]byte(obs.Channel))
	h.Write([]byte{0})
	h.Write([]byte(obs.Destination.Domain))
	h.Write([]byte{0})
	h.Write([]byte(obs.Object.Path))
	h.Write([]byte{0})
	h.Write(obs.Inline)
	return hex.EncodeToString(h.Sum(nil))
}

// approvalStateFor reads what is currently known about one key, sweeping
// expired entries the same way hold does for justify prompts.
func (s *Server) approvalStateFor(key string) (approvalState, bool) {
	now := s.opt.Now()

	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()

	for k, st := range s.approvals {
		if now.After(st.expiresAt) {
			delete(s.approvals, k)
		}
	}
	st, ok := s.approvals[key]
	if !ok {
		return approvalState{}, false
	}
	return st, true
}

// fileApproval asks the control plane about one dedupe key, at most once per
// ApprovalCacheTTL: a key already known -- filed and awaiting a decision, or
// decided -- is left alone here. NoteApprovalFiled, NoteApprovalDecision and
// ForgetApproval are what move it on, all called from the agent's
// background loop, never from here: this runs inside Handle, under Budget,
// and the one thing this whole feature must never do is make that call wait
// on the network. See ApprovalFilings.
func (s *Server) fileApproval(filing ApprovalFiling) filingOutcome {
	s.approvalMu.Lock()
	if _, ok := s.approvals[filing.DedupeKey]; ok {
		s.approvalMu.Unlock()
		return filingKnown
	}
	if s.approvals == nil {
		s.approvals = make(map[string]approvalState)
	}
	s.approvals[filing.DedupeKey] = approvalState{
		status: approvalStatusPending, expiresAt: s.opt.Now().Add(ApprovalCacheTTL),
	}
	s.approvalMu.Unlock()

	select {
	case s.approvalFilings <- filing:
		return filingQueued
	default:
		// The queue is full. The cache entry above still stands, so this
		// content is not re-offered on every retry; it simply never reaches
		// the control plane until something drains the backlog and this
		// entry ages out. Allowing is not the honest outcome the way it is
		// for a saturated evaluation slot: an approve policy's whole point
		// is that the operation does not proceed without a decision, so a
		// full queue is treated the same as a still-undecided one, not as a
		// reason to let it through.
		return filingFull
	}
}

// AskApproval is fileApproval for a channel outside the browser that holds
// its operation itself while it waits -- the print gate, which keeps a job
// held in the queue. It files the request once (the same queue, cache and
// background loop as a browser approval, so the control plane and the
// approver see one kind of request) and reports what is known now:
// "pending", "approved" or "denied", with the approver's note once decided.
// Never waits on the network.
func (s *Server) AskApproval(filing ApprovalFiling) (status, note string) {
	if st, ok := s.approvalStateFor(filing.DedupeKey); ok {
		return st.status, st.note
	}
	s.fileApproval(filing)
	return approvalStatusPending, ""
}

// ApprovalFilings is what the agent's background loop drains to actually
// call the control plane. Exported because that loop, and every network
// call this feature makes, lives in internal/agent/agent.go, not here --
// this package holds the cache and the queue, never a client.
func (s *Server) ApprovalFilings() <-chan ApprovalFiling {
	return s.approvalFilings
}

// NoteApprovalFiled records the control plane's answer to a filing: the id
// it assigned and its status at that moment. Called by the agent's
// background loop after ApprovalFilings delivers one and the filing call
// returns.
func (s *Server) NoteApprovalFiled(key, requestID, status string) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	s.approvals[key] = approvalState{
		requestID: requestID, status: status, expiresAt: s.opt.Now().Add(ApprovalCacheTTL),
	}
}

// ForgetApproval discards a key's cached state, so the next attempt files a
// fresh request instead of waiting out ApprovalCacheTTL. Called by the
// background loop when a filing attempt fails outright (a network error, not
// a decision) -- the cache should not remember a request that was never
// actually made.
func (s *Server) ForgetApproval(key string) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	delete(s.approvals, key)
}

// PendingApprovalIDs returns the dedupe keys still awaiting a decision,
// mapped to the request id the control plane assigned -- what the
// background loop polls on each tick.
func (s *Server) PendingApprovalIDs() map[string]string {
	now := s.opt.Now()

	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()

	out := make(map[string]string)
	for key, st := range s.approvals {
		if st.status == approvalStatusPending && st.requestID != "" && now.Before(st.expiresAt) {
			out[key] = st.requestID
		}
	}
	return out
}

// NoteApprovalDecision records a decision learned from a status poll, with
// the approver's note when they left one -- the user who was refused is the
// person who most needs to read it. Refreshed the same TTL as a fresh filing:
// from this moment, the decision is what a retry of this content gets, for
// ApprovalCacheTTL -- not forever.
func (s *Server) NoteApprovalDecision(key, requestID, status, note string) {
	s.approvalMu.Lock()
	defer s.approvalMu.Unlock()
	s.approvals[key] = approvalState{
		requestID: requestID, status: status, note: note, expiresAt: s.opt.Now().Add(ApprovalCacheTTL),
	}
}

// approvalNote is the approver's note on a decided key, or empty.
func (s *Server) approvalNote(key string) string {
	st, ok := s.approvalStateFor(key)
	if !ok {
		return ""
	}
	return st.note
}

// decidedMessage is what the person waiting on a decision is told once it is
// made. Not the policy's own message: that one explains why approval is
// needed, and repeated after the decision it reads as still pending.
func decidedMessage(approved bool, note string) string {
	note = strings.TrimSpace(note)
	switch {
	case approved && note != "":
		return "Approved after review: " + note
	case approved:
		return "Approved after review. This has been recorded."
	case note != "":
		return "Your request was denied: " + note
	default:
		return "Your request was reviewed and denied. Ask your administrator if you need to do this."
	}
}

// approverContext says what was being attempted, for the person deciding:
// the file and where it was going, or for a prompt, where it was going.
// Metadata only -- the same the Events page shows an analyst. Never content:
// an approval queue is not an evidence viewer.
func approverContext(obs collector.Observation) string {
	file := path.Base(strings.ReplaceAll(obs.Object.Path, "\\", "/"))
	dest := obs.Destination.Domain
	switch {
	case obs.Object.Path != "" && dest != "":
		return file + " to " + dest
	case obs.Object.Path != "":
		return file
	case dest != "":
		return "sent to " + dest
	}
	return ""
}
