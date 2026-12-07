package browser

import (
	"context"
	"strings"
)

// MaxMissedPerReport bounds one KindMissed request. The extension keeps no
// more than this either; anything beyond is a count the extension could not
// hold, not something worth a bigger message.
const MaxMissedPerReport = 50

// recordMissed takes the extension's report of checks it allowed while the
// agent was unreachable (DLP-4).
//
// Every one of those was a fail-open with no decision behind it, and until
// the extension reported them they left no trace at all: the agent never saw
// the request, so nothing was counted or logged. Counted into Missed, which
// the heartbeat carries as browser_missed, and logged once per report with
// the person the connection belongs to -- the kernel's answer where the
// listener identified the peer, never the extension's.
func (s *Server) recordMissed(ctx context.Context, req Request) Response {
	resp := Response{ID: req.ID, Allow: true, Reason: ReasonAcknowledge}
	missed := req.Missed
	if len(missed) > MaxMissedPerReport {
		missed = missed[:MaxMissedPerReport]
	}
	if len(missed) == 0 {
		return resp
	}
	s.missed.Add(int64(len(missed)))

	kinds := map[string]int{}
	var hosts []string
	seen := map[string]bool{}
	for _, m := range missed {
		kinds[clip(m.Kind, 32)]++
		if h := clip(strings.ToLower(m.Host), 253); h != "" && !seen[h] && len(hosts) < 10 {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	user := ""
	if p, ok := peerFrom(ctx); ok {
		user = p.User
	}
	s.opt.Log.Warn("browser checks were allowed while the agent was unreachable",
		"count", len(missed), "kinds", kinds, "hosts", hosts, "user", user,
		"first_at_ms", missed[0].At, "last_at_ms", missed[len(missed)-1].At)
	return resp
}
