package browser

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"
	"unicode/utf8"
)

// "Report as false positive" on a block or warn message.
//
// The person who was stopped says, with one click and an optional comment,
// that the policy got it wrong. The report is about the event that stopped
// them, not about them: it carries the event's id (the one the agent gave
// the event it recorded for this decision), the deciding policy, and the
// comment, and the control plane marks that event "reported by the employee
// as a false positive" and counts it towards tuning the policy.
//
// Like an exception request, the report quotes a token from the answer that
// offered it rather than naming an event: the extension is a program on the
// person's own machine and is not believed about which event, or which
// policy, it means. A token is single-use and short-lived, and only an
// answer whose event was actually recorded gets one -- a justify prompt
// still waiting for its reason has no event yet to report.
//
// Nothing here waits on the network. A report is queued for the agent's
// background loop (FalsePositiveFilings), the same split approvals.go
// makes, and the person is told it was sent once it is queued.

// ReportOfferTTL is how long a report can be made after the message that
// offered it.
const ReportOfferTTL = 15 * time.Minute

// MaxReportOffers bounds outstanding offers, for the same reason
// MaxExceptionOffers does.
const MaxReportOffers = 64

// MaxPendingReports bounds reports queued for the control plane. A full
// queue refuses the report and says so; it never blocks the browser.
const MaxPendingReports = 32

// MaxReportCommentChars bounds the optional comment. The control plane
// checks the same bound again.
const MaxReportCommentChars = 500

// FalsePositiveFiling is one report waiting to be handed to the control
// plane: the event, the policy that decided it, and the person's comment.
// No content, no file name, no destination.
type FalsePositiveFiling struct {
	EventID  string
	PolicyID string
	Comment  string
}

type reportOffer struct {
	eventID   string
	policyID  string
	expiresAt time.Time
}

// offerReport remembers the event behind a message and returns the token
// that lets the person report it, or "" when no report can be offered.
func (s *Server) offerReport(result Result) string {
	if result.EventID == "" || result.PolicyID == "" {
		return ""
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	token := hex.EncodeToString(raw[:])
	now := s.opt.Now()

	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	for k, o := range s.reports {
		if now.After(o.expiresAt) {
			delete(s.reports, k)
		}
	}
	if len(s.reports) >= MaxReportOffers {
		return ""
	}
	s.reports[token] = reportOffer{
		eventID: result.EventID, policyID: result.PolicyID, expiresAt: now.Add(ReportOfferTTL),
	}
	return token
}

// takeReport returns and forgets one offer: one message, one report.
func (s *Server) takeReport(token string) (reportOffer, bool) {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	o, ok := s.reports[token]
	if !ok {
		return reportOffer{}, false
	}
	delete(s.reports, token)
	if s.opt.Now().After(o.expiresAt) {
		return reportOffer{}, false
	}
	return o, true
}

// reportFalsePositive answers a KindFalsePositive request.
func (s *Server) reportFalsePositive(req Request) Response {
	resp := Response{ID: req.ID, Allow: true, Reason: ReasonReportUnavailable}

	comment := strings.TrimSpace(req.Comment)
	if !utf8.ValidString(comment) || utf8.RuneCountInString(comment) > MaxReportCommentChars {
		resp.Reason = ReasonMalformed
		resp.Message = "Keep the comment under 500 characters."
		return resp
	}
	offer, ok := s.takeReport(req.ReportToken)
	if !ok {
		resp.Message = "This report has expired. If it happens again, report it from the new message."
		return resp
	}
	select {
	case s.reportFilings <- FalsePositiveFiling{EventID: offer.eventID, PolicyID: offer.policyID, Comment: comment}:
		resp.Reason = ReasonReported
		resp.Message = "Thanks. Your administrator will see that you think this was a mistake."
	default:
		// Put the offer back: a report that never reached the queue must be
		// sendable again from the same message.
		s.reportMu.Lock()
		s.reports[req.ReportToken] = offer
		s.reportMu.Unlock()
		resp.Message = "Your report could not be sent just now. Try again in a few minutes."
	}
	return resp
}

// FalsePositiveFilings is what the agent's background loop drains to send
// reports to the control plane.
func (s *Server) FalsePositiveFilings() <-chan FalsePositiveFiling {
	return s.reportFilings
}
