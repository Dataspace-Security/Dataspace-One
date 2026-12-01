package browser

import (
	"context"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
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
	// the operation stays refused -- the upload was never permitted -- and the
	// attempt is recorded as declined: somebody tried to send this, was asked
	// why, and did not say. That is the finding, and it must not vanish.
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
func (s *Server) hold(key promptKey, obs collector.Observation, result Result) bool {
	now := s.opt.Now()

	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()

	// Expired prompts are cleared here as well as by the minute sweep, so the
	// ceiling below counts only prompts somebody could still answer. Each is
	// recorded as abandoned once the lock is released.
	expired := s.expiredLocked(now)
	defer s.recordAbandoned(expired)
	if len(s.pending) >= MaxPendingPrompts {
		return false
	}

	if s.pending == nil {
		s.pending = make(map[promptKey]pendingPrompt, MaxPendingPrompts)
	}
	s.pending[key] = pendingPrompt{obs: obs, result: result, deadline: now.Add(PromptTTL)}
	return true
}

// take removes and returns a pending prompt.
//
// Removed whether or not it had expired, because either way this id is spent: a
// second answer to the same prompt must not be able to record the operation
// twice.
func (s *Server) take(key promptKey) (pendingPrompt, bool) {
	s.pendingMu.Lock()
	p, ok := s.pending[key]
	if ok {
		delete(s.pending, key)
	}
	s.pendingMu.Unlock()

	if !ok {
		return pendingPrompt{}, false
	}
	if s.opt.Now().After(p.deadline) {
		// Answered too late: the answer is not accepted, but the attempt is
		// recorded, once, as abandoned.
		s.recordAbandoned([]pendingPrompt{p})
		return pendingPrompt{}, false
	}
	return p, true
}

// SweepExpired records and forgets every prompt nobody answered in time,
// reporting how many. Serve runs it each minute; it is exported for tests
// and for a caller shutting the channel down.
func (s *Server) SweepExpired() int {
	s.pendingMu.Lock()
	expired := s.expiredLocked(s.opt.Now())
	s.pendingMu.Unlock()
	s.recordAbandoned(expired)
	return len(expired)
}

// expiredLocked removes the prompts past their deadline and returns them.
// The caller holds pendingMu.
func (s *Server) expiredLocked(now time.Time) []pendingPrompt {
	var out []pendingPrompt
	for key, p := range s.pending {
		if now.After(p.deadline) {
			out = append(out, p)
			delete(s.pending, key)
		}
	}
	return out
}

// recordAbandoned records each expired prompt as declined: the operation was
// refused and never happened, and nobody gave a reason for it.
func (s *Server) recordAbandoned(prompts []pendingPrompt) {
	for _, p := range prompts {
		obs := p.obs
		obs.Declined = true
		s.denied.Add(1)
		// No channel context here: these prompts expired with nobody
		// waiting, and the record is a real decline, so no budget can have
		// out-lived the evaluation.
		r, err := s.opt.Decider.Evaluate(context.Background(), obs)
		if err != nil {
			s.failures.Add(1)
			s.opt.Log.Warn("could not record an abandoned prompt", "err", err)
		}
		settle(r, false)
	}
}
