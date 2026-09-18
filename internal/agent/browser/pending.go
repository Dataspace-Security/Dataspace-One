package browser

import (
	"time"

	"github.com/dataspace-security/dlp/internal/agent/collector"
)

// Limits on outstanding justification prompts.
const (
	// MaxJustificationBytes bounds the reason a user may type. Long enough for
	// a real sentence and a ticket number, short enough that the field is not a
	// way to push arbitrary content into the event store through a channel that
	// exists to keep content out of it.
	MaxJustificationBytes = 2000

	// PromptTTL is how long an unanswered prompt is remembered.
	//
	// Long enough that somebody can read the message, think, and find the
	// ticket number; short enough that a browser left open overnight is not
	// still holding the file's contents in the agent's memory. When it expires
	// the operation is simply refused, which is the safe direction: the upload
	// was never permitted, so nothing is lost by continuing not to permit it.
	PromptTTL = 5 * time.Minute

	// MaxPendingPrompts bounds how many can be outstanding at once.
	//
	// Each one holds the content that was being uploaded, so this is a memory
	// ceiling as much as a counter, and the agent has a hard one. A page that
	// fires a hundred uploads must not be able to pin a hundred file buffers by
	// simply never answering.
	MaxPendingPrompts = 32
)

// pendingPrompt is an operation waiting on the person at the keyboard.
type pendingPrompt struct {
	obs      collector.Observation
	result   Result
	deadline time.Time
}

// hold remembers an observation until the user answers, reporting false when
// there is no room.
func (s *Server) hold(id uint64, obs collector.Observation, result Result) bool {
	now := s.opt.Now()

	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()

	// Swept on write rather than by a timer. There is no background goroutine to
	// leak, nothing runs on an idle agent, and the only moment the size matters
	// is the moment something is being added.
	for key, p := range s.pending {
		if now.After(p.deadline) {
			delete(s.pending, key)
		}
	}
	if len(s.pending) >= MaxPendingPrompts {
		return false
	}

	if s.pending == nil {
		s.pending = make(map[uint64]pendingPrompt, MaxPendingPrompts)
	}
	s.pending[id] = pendingPrompt{obs: obs, result: result, deadline: now.Add(PromptTTL)}
	return true
}

// take removes and returns a pending prompt.
//
// Removed whether or not it had expired, because either way this id is spent: a
// second answer to the same prompt must not be able to record the operation
// twice.
func (s *Server) take(id uint64) (pendingPrompt, bool) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()

	p, ok := s.pending[id]
	if !ok {
		return pendingPrompt{}, false
	}
	delete(s.pending, id)

	if s.opt.Now().After(p.deadline) {
		return pendingPrompt{}, false
	}
	return p, true
}
