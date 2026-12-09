package browser

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Every block explains itself and offers a request.
//
// When a policy stops, warns about, redacts or asks for a reason for
// something in the browser, the answer carries what the person needs to
// understand it -- the policy's name, the data it was about, the
// administrator's "do this instead" line -- and an ExceptionToken. Quoting
// that token back in a KindException request, with a reason and a time box,
// files an exception request in the control plane's Exception requests
// queue, through the same filing queue and background loop an approve
// verdict uses (approvals.go): nothing here waits on the network.
//
// Approving a request grants a time-boxed exception that reaches the device
// in its signed exceptions document and is laid over the bundle on every
// decision (internal/agent/exceptions.go); exception_codes.go is the offline
// code and the "approved until" notice. USB and file operations have no
// prompt on the device at all, so they cannot offer the request -- though a
// grant, once made, applies to the policy on every channel.

// ExceptionOfferTTL is how long an offer stays good after the prompt that
// made it: long enough to write a reason, short enough that a token left in
// a page's memory is worthless soon after.
const ExceptionOfferTTL = 15 * time.Minute

// MaxExceptionOffers bounds outstanding offers. A page that triggers many
// blocks must not be able to grow this map without limit; past it, prompts
// simply stop offering the request until offers expire.
const MaxExceptionOffers = 64

// exceptionOffer is what the agent remembers about one prompt that offered
// an exception: enough to file the request, never the content.
type exceptionOffer struct {
	policyID   string
	policyName string
	channel    string
	operation  string // collector.Op*: an upload and a paste share a channel
	what       string // approverContext: file and destination, or destination
	domain     string
	// user is the account the prompt was answered to: the connection's,
	// where the listener identified it (peer.go), else the agent's default.
	user string
	// eventID is the event the stopping decision recorded, if any.
	eventID   string
	expiresAt time.Time
}

// offerException remembers the policy and destination behind a prompt and
// returns the token that lets the person ask for an exception to it, or ""
// when no offer can be made (no deciding policy, or too many outstanding).
func (s *Server) offerException(obs collector.Observation, result Result) string {
	if result.PolicyID == "" {
		return ""
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	token := hex.EncodeToString(raw[:])
	now := s.opt.Now()

	s.offerMu.Lock()
	defer s.offerMu.Unlock()
	for k, o := range s.offers {
		if now.After(o.expiresAt) {
			delete(s.offers, k)
		}
	}
	if len(s.offers) >= MaxExceptionOffers {
		return ""
	}
	s.offers[token] = exceptionOffer{
		policyID: result.PolicyID, policyName: result.PolicyName,
		channel: obs.Channel, operation: obs.Operation, what: approverContext(obs), domain: obs.Destination.Domain,
		user: obs.Actor.User, eventID: result.EventID, expiresAt: now.Add(ExceptionOfferTTL),
	}
	return token
}

// takeOffer returns and forgets one offer. Single use: one prompt, one
// request. An offer made to one account is not redeemable from another's
// connection, and is left for its owner: the token is only ever handed to
// the connection that was stopped, so another user presenting it is
// presenting something they were not given.
func (s *Server) takeOffer(token, user string) (exceptionOffer, bool) {
	s.offerMu.Lock()
	defer s.offerMu.Unlock()
	o, ok := s.offers[token]
	if !ok || (user != "" && o.user != "" && o.user != user) {
		return exceptionOffer{}, false
	}
	delete(s.offers, token)
	if s.opt.Now().After(o.expiresAt) {
		return exceptionOffer{}, false
	}
	return o, true
}

// exceptionDedupeKey identifies what an exception would be to and who is
// asking: the policy, the channel, the destination and the person -- not the
// content, which is the point of an exception over an approval. The same
// person asking twice about the same thing files one request; two people on
// one machine asking about the same thing file one each, since each is asking
// for their own exception.
func exceptionDedupeKey(o exceptionOffer, user string) string {
	h := sha256.New()
	for _, part := range []string{"exception", o.policyID, o.channel, o.domain, user} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return "exception:" + hex.EncodeToString(h.Sum(nil))
}

// requestException answers a KindException request. ctx carries the
// connection's peer, whose account the request is filed for.
func (s *Server) requestException(ctx context.Context, req Request) Response {
	resp := Response{ID: req.ID, Allow: true, Reason: ReasonExceptionUnavailable}

	reason := strings.TrimSpace(req.Reason)
	if !protocol.ValidExceptionDuration(req.Duration) ||
		len([]rune(reason)) < protocol.MinExceptionReasonChars {
		resp.Reason = ReasonMalformed
		resp.Message = "Say why you need this (a sentence is enough) and choose how long for."
		return resp
	}

	// The kernel's answer for who is asking, never the page's; on a
	// connection nobody identified, whoever the prompt was answered to.
	user := ""
	if p, identified := peerFrom(ctx); identified {
		user = p.User
	}
	offer, ok := s.takeOffer(req.ExceptionToken, user)
	if !ok {
		resp.Message = "This request has expired. Try again, and ask from the new message."
		return resp
	}

	message := "Exception to “" + nameOr(offer.policyName) + "”"
	if offer.what != "" {
		message = offer.what + " — " + message
	}
	if user == "" {
		user = offer.user
	}
	filing := ApprovalFiling{
		DedupeKey: exceptionDedupeKey(offer, user),
		Channel:   offer.channel,
		// The person asking, not the agent's default account: for a system
		// agent that is the service account, and the approver would be
		// granting an exception to nobody they know. Empty only where no
		// account is known at all, which leaves the agent's default.
		ActorUser: user,
		Message:   clip(message, 2000),
		Kind:      protocol.ApprovalKindException,
		Reason:    clip(reason, protocol.MaxExceptionReasonBytes),
		Duration:  req.Duration,
		PolicyID:  offer.policyID,
		// Destination: offer.domain, the host the stopped operation was
		// going to, read by the agent rather than claimed by the page.
		Destination: offer.domain,
		EventID:     offer.eventID,
		Operation:   offer.operation,
	}
	switch s.fileApproval(filing) {
	case filingQueued:
		resp.Reason = ReasonExceptionRequested
		resp.Message = "Your request has been sent to your administrator. Nothing changes until they approve it."
	case filingKnown:
		resp.Reason = ReasonExceptionRequested
		resp.Message = "You have already asked for this. Your administrator will see one request."
	default:
		// Not remembered: a request that never reached the queue must be
		// askable again, not silently swallowed for ApprovalCacheTTL.
		s.ForgetApproval(filing.DedupeKey)
		resp.Message = "Your request could not be sent just now. Try again in a few minutes."
	}
	return resp
}

func nameOr(name string) string {
	if strings.TrimSpace(name) == "" {
		return "a data-protection policy"
	}
	return name
}

// explained adds the explanation and the exception offer to an answer that
// stopped, warned about, redacted or asked a reason for something.
//
// Only those outcomes, and only for something still in flight: an allowed
// upload has nothing to explain, and an AI response is already on screen.
// Nothing is added while the kill switch is thrown -- that is a decision not
// to act on the tenant's policies, and an explanation of one is acting on it.
func (s *Server) explained(req Request, obs collector.Observation, result Result, resp Response) Response {
	if req.Kind == KindResponse || result.Suppressed || result.PolicyID == "" {
		return resp
	}
	switch resp.Reason {
	case ReasonPolicyDeny, ReasonWarn, ReasonJustify, ReasonRedacted,
		ReasonApprovalPending, ReasonApprovalDenied:
	default:
		return resp
	}
	resp.PolicyName = result.PolicyName
	resp.DataTypes = result.DataTypes
	resp.Instead = result.Instead
	resp.Translations = result.Translations
	if link, _ := toolLink(result.PolicyLink); link != "" {
		resp.PolicyLink = link
	}
	if obs.Channel == collector.ChannelAIPrompt {
		resp.ApprovedToolURL, resp.ApprovedToolName = toolLink(result.ApprovedAITool)
	}
	resp.ExceptionToken = s.offerException(obs, result)
	resp.ReportToken = s.offerReport(result)
	resp.Coaching = result.Coaching
	resp.NoticeURL = result.NoticeURL
	resp.ProductName, resp.BrandColor = result.ProductName, result.BrandColor
	return resp
}

// toolLink returns an approved tool's URL and the name to show for it, its
// host without "www.". Only https: the API refuses anything else, and this
// refuses it again rather than hand a page a javascript: link to render.
func toolLink(raw string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", ""
	}
	return u.String(), strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
}
