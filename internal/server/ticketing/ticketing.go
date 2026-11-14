// Package ticketing sends one incident to wherever a tenant wants a ticket
// filed -- Jira, ServiceNow, or anything else that can receive a signed
// webhook.
//
// docs/features/12-integrations.md names "Ticketing (Jira, ServiceNow)" as
// unbuilt. This does not speak either vendor's REST API: doing that against
// a service this codebase cannot run a real account against during
// development is exactly the half-support
// docs/features/11-platform-deployment.md's KMS-backend entry already
// declines for the same reason -- claiming a backend before running it
// against the real service. A generic, signed webhook is the one shape every
// "ticketing system" already exposes (Jira's own automation webhook
// trigger, a ServiceNow Flow Designer inbound webhook, or middleware --
// Zapier, Tines, n8n -- in front of either), and the one this package can
// actually test end to end.
//
// Reuses internal/server/siem's SSRF guard (Reach) rather than a second copy
// of the same address-policy logic: a ticketing webhook is exactly the same
// shape of risk SIEM forwarding's own header already states -- a tenant
// administrator's URL is attacker-controlled input to *our* infrastructure
// in the multi-tenant service, and legitimately on a private network in the
// customer-hosted edition.
package ticketing

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/google/uuid"
)

// dialTimeout and writeTimeout mirror siem's own reasoning: an analyst
// clicking "create ticket" is a synchronous request waiting on this call,
// and a destination that has stopped answering must fail fast rather than
// hold the request open.
const (
	dialTimeout  = 5 * time.Second
	writeTimeout = 10 * time.Second
)

// Destination is where a tenant's tickets go.
type Destination struct {
	Name string
	// URL is the webhook endpoint. Always https outside the customer-hosted
	// edition -- the same rule siem.newWebhookSink enforces, and enforced
	// the same way here, at validation time in the API layer, since this
	// package has no per-call notion of which edition is running.
	URL string
	// Secret signs the delivery, the same HMAC-over-timestamp-and-body
	// scheme siem's webhook sink already uses.
	Secret []byte
	// Reach is the SSRF policy; see internal/server/siem/guard.go.
	Reach siem.Reach
}

// Ticket is the incident summary sent to the destination. Deliberately the
// same shape an analyst already reads on the incident detail page -- a
// receiver writing a handler should not have to reverse-engineer fields no
// console page shows.
type Ticket struct {
	TenantSlug  string    `json:"tenant_slug"`
	IncidentID  uuid.UUID `json:"incident_id"`
	Severity    string    `json:"severity"`
	Status      string    `json:"status"`
	RiskScore   int       `json:"risk_score"`
	Channel     string    `json:"channel,omitempty"`
	ActorUser   string    `json:"actor_user,omitempty"`
	Summary     string    `json:"summary"`
	EventCount  int       `json:"event_count"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	RequestedBy string    `json:"requested_by"`
}

// Summarize builds the one-line description a ticket's reader sees first --
// the same aggregate-rather-than-enumerate reasoning
// compliance.DraftBreachNotification's own writeDetected already applies,
// scaled down to one line instead of a section.
//
// Takes primitive fields rather than a store.Incident so this package keeps
// the dependency-light shape its own header describes: internal/server/api
// (an analyst filing a ticket) and internal/server/maintenance (the
// escalation sweep auto-filing one) both already have an incident in hand,
// in two different shapes, and extract what they need rather than this
// package taking on a store dependency to accept either directly.
func Summarize(severity string, eventCount int, channel string) string {
	parts := []string{strings.ToUpper(severity) + " severity"}
	if eventCount > 0 {
		parts = append(parts, fmt.Sprintf("%d event(s)", eventCount))
	}
	if channel != "" {
		parts = append(parts, channel+" channel")
	}
	return strings.Join(parts, ", ")
}

// webhookPayload is what a receiver parses.
type webhookPayload struct {
	Vendor  string    `json:"vendor"`
	Product string    `json:"product"`
	SentAt  time.Time `json:"sent_at"`
	Ticket  Ticket    `json:"ticket"`
}

// CreateTicket delivers one ticket to a destination.
//
// No retry and no queue: this is a synchronous, analyst-triggered action,
// not a background drain like SIEM forwarding. A failure is returned to the
// caller to show the analyst directly, the same "see the failure now"
// reasoning handleTestSIEMDestination already states for its own button.
//
// Deliberately does not attempt to parse a ticket ID or URL out of the
// response: the response shape is whatever the receiver's own automation
// chooses to send back, and guessing at one vendor's shape here would be the
// same overclaim building a Jira-specific client without a real account to
// run it against would be. Success is "the destination accepted the
// delivery" (2xx), nothing more.
func CreateTicket(ctx context.Context, dest Destination, ticket Ticket) error {
	u, err := url.Parse(dest.URL)
	if err != nil {
		return fmt.Errorf("ticketing: %q is not a URL", dest.URL)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && dest.Reach == siem.ReachPrivate) {
		return fmt.Errorf("ticketing: webhook must be https")
	}

	body, err := json.Marshal(webhookPayload{
		Vendor: siem.Vendor, Product: siem.Product, SentAt: time.Now().UTC(), Ticket: ticket,
	})
	if err != nil {
		return err
	}

	client := &http.Client{
		Timeout: writeTimeout,
		Transport: &http.Transport{
			DialContext:       dest.Reach.DialContext(dialTimeout),
			ForceAttemptHTTP2: true,
		},
		// A redirect is a second URL the tenant did not configure and the
		// guard would have to re-check; siem's webhook sink refuses one for
		// the same reason.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dest.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", siem.Vendor+"-"+siem.Product)

	if len(dest.Secret) > 0 {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, dest.Secret)
		mac.Write([]byte(ts))
		mac.Write([]byte{'.'})
		mac.Write(body)
		req.Header.Set("X-Dataspace-Timestamp", ts)
		req.Header.Set("X-Dataspace-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Drained and capped, the same reasoning siem's webhook sink states: a
	// receiver that answers with a gigabyte must not be able to make this
	// call read it.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	if resp.StatusCode >= 300 {
		return fmt.Errorf("ticketing: webhook returned %s", resp.Status)
	}
	return nil
}
