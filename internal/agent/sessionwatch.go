package agent

import (
	"log/slog"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/tamper"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// The session watcher keeps dssone-session running in every signed-in
// person's session (ADR 0021), from the service:
//
//   - Sessions already open when the service starts (an install or upgrade
//     made while people are signed in) get a helper at once, rather than at
//     their next sign-in.
//   - A new sign-in has helperGrace for the HKLM Run entry to start it; after
//     that the service starts it.
//   - A helper that was connected and is gone while its session is still
//     active was ended (or crashed). That is reported once as tampering,
//     and the helper is started again.
//   - A helper the service started that has not connected within helperGrace
//     is reported once as missing, and starting it is retried every grace.
//
// Platform specifics (listing sessions, starting a process in one) are behind
// sessionPlatform; the rules are here, where they can be tested anywhere.

// userSession is one active desktop session and the account signed in to it.
type userSession struct {
	ID   uint32
	User string
}

type sessionPlatform interface {
	Active() ([]userSession, error)
	Launch(id uint32) error
}

// helperGrace is how long a helper has to connect.
const helperGrace = 2 * time.Minute

type helperState struct {
	user      string
	connected int
	everSeen  bool      // a helper has been connected in this session
	waitUntil time.Time // no action before this
	launched  bool      // the service started the last helper here
	reported  bool      // the current absence was already reported
	goneAt    time.Time // when a connected helper was first seen missing
}

// signOutDebounce is how long a helper must stay gone from a session that
// still looks active before it counts as ended: at sign-out the helper exits
// a moment before the session leaves the list.
const signOutDebounce = 20 * time.Second

type sessionWatch struct {
	mu       sync.Mutex
	plat     sessionPlatform
	sessions map[uint32]*helperState
	started  bool
	now      func() time.Time
	report   func(detail string)
	log      *slog.Logger
}

func newSessionWatch(plat sessionPlatform, report func(string), log *slog.Logger) *sessionWatch {
	return &sessionWatch{plat: plat, sessions: map[uint32]*helperState{}, now: time.Now, report: report, log: log}
}

// connected records a helper connection from session id; the returned func
// records its end.
func (w *sessionWatch) connected(id uint32) func() {
	w.mu.Lock()
	st := w.state(id)
	st.connected++
	st.everSeen = true
	st.reported = false
	st.launched = false
	st.goneAt = time.Time{}
	w.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			w.mu.Lock()
			if st.connected > 0 {
				st.connected--
			}
			w.mu.Unlock()
		})
	}
}

func (w *sessionWatch) state(id uint32) *helperState {
	st := w.sessions[id]
	if st == nil {
		st = &helperState{}
		w.sessions[id] = st
	}
	return st
}

// reconcile compares active sessions with connected helpers and acts.
func (w *sessionWatch) reconcile() {
	active, err := w.plat.Active()
	if err != nil {
		w.log.Debug("could not list sessions", "err", err)
		return
	}
	now := w.now()
	w.mu.Lock()
	first := !w.started
	w.started = true
	seen := map[uint32]bool{}
	var launch []uint32
	var reports []string
	for _, s := range active {
		seen[s.ID] = true
		st, known := w.sessions[s.ID]
		if !known {
			st = w.state(s.ID)
			if !first {
				// A new sign-in: the Run entry starts the helper.
				st.waitUntil = now.Add(helperGrace)
			}
		}
		st.user = s.User
		if st.connected > 0 {
			st.goneAt = time.Time{}
			continue
		}
		if st.everSeen && st.goneAt.IsZero() {
			st.goneAt = now
			continue
		}
		if st.everSeen && now.Sub(st.goneAt) < signOutDebounce {
			continue
		}
		if st.everSeen {
			// It was running here and is gone, the session still open.
			reports = append(reports, "dssone-session stopped in the session of "+who(s.User)+
				" while they were signed in; the clipboard was unprotected until it was restarted")
			st.everSeen = false
			st.reported = true
			st.goneAt = time.Time{}
			st.waitUntil = time.Time{}
		}
		if now.Before(st.waitUntil) {
			continue
		}
		if st.launched && !st.reported {
			reports = append(reports, "dssone-session is not running in the session of "+who(s.User)+
				": it was started and did not connect, so the clipboard is not protected there")
			st.reported = true
		}
		st.launched = true
		st.waitUntil = now.Add(helperGrace)
		launch = append(launch, s.ID)
	}
	for id, st := range w.sessions {
		if !seen[id] && st.connected == 0 {
			delete(w.sessions, id) // signed out
		}
	}
	w.mu.Unlock()

	for _, d := range reports {
		w.report(d)
	}
	for _, id := range launch {
		if err := w.plat.Launch(id); err != nil {
			w.log.Warn("could not start dssone-session in a session", "session", id, "err", err)
		}
	}
}

func who(user string) string {
	if user == "" {
		return "a signed-in person"
	}
	return user
}

// reportSessionHelper files a tamper report for a missing helper; the next
// heartbeat delivers it (tamper_hooks.go).
func (a *Agent) reportSessionHelper(detail string) {
	if len(detail) > 500 {
		detail = detail[:500]
	}
	a.log.Warn("clipboard helper not running", "detail", detail)
	if err := tamper.QueueReport(a.cfg.DataDir, protocol.TamperReport{
		Kind: protocol.TamperSessionHelper, Detail: detail, OccurredAt: time.Now().UTC(),
	}); err != nil {
		a.log.Warn("could not queue a tamper report", "err", err)
	}
}
