package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Workspace routes: a tenant-wide channel that hears about an event kind
// regardless of anyone's personal preference. Five kinds, two mechanisms:
//
//   email                 the same relay personal email uses, one Send per
//                         address in the list.
//   slack, teams, webhook a signed HTTPS POST. Slack and Teams incoming
//                         webhooks both accept {"text": ...}, so that is
//                         the whole body for those two; a plain webhook
//                         gets the fields separately as well, for a
//                         receiver that wants to template its own message.
//   pagerduty             the Events API v2 "trigger" shape, with the
//                         routing key the admin gave, kept sealed.
//
// The HTTP mechanics -- SSRF guard, no redirects, bounded body, HMAC over
// timestamp and body -- are the ones internal/server/ticketing already
// uses, and for the same reasons that package states.

// Route kinds, as notification_routes.kind stores them.
const (
	RouteSlack     = "slack"
	RouteTeams     = "teams"
	RouteEmail     = "email"
	RouteWebhook   = "webhook"
	RoutePagerDuty = "pagerduty"
)

// ValidRouteKind reports whether a kind is one the schema accepts.
func ValidRouteKind(k string) bool {
	switch k {
	case RouteSlack, RouteTeams, RouteEmail, RouteWebhook, RoutePagerDuty:
		return true
	}
	return false
}

// PagerDutyEventsURL is where Events API v2 deliveries go. A variable, not
// a constant, so a test can point it at a loopback server.
var PagerDutyEventsURL = "https://events.pagerduty.com/v2/enqueue"

const (
	routeDialTimeout  = 5 * time.Second
	routeWriteTimeout = 10 * time.Second
)

// deliverToRoutes sends an event to every enabled route listening for its
// kind, recording health per route. Best-effort per route: one failing
// Slack endpoint does not stop the PagerDuty page.
func (s *Service) deliverToRoutes(ctx context.Context, tenantID uuid.UUID, kind Kind, p Payload) {
	routes, err := s.db.ListNotificationRoutes(ctx, tenantID)
	if err != nil {
		s.log.Warn("notify: list routes failed", "err", err)
		return
	}
	for _, r := range routes {
		if !r.Enabled || !routeListens(r, kind) {
			continue
		}
		if err := s.DeliverRoute(ctx, r, kind, p); err != nil {
			s.log.Warn("notify: route delivery failed", "route", r.ID, "kind", r.Kind, "err", err)
		}
	}
}

func routeListens(r store.NotificationRoute, kind Kind) bool {
	for _, e := range r.Events {
		if e == string(kind) {
			return true
		}
	}
	return false
}

// DeliverRoute sends one event to one route and records the outcome on the
// route's health columns. Exported for the console's Test button, which
// sends a synthetic payload the same way a real event would go.
func (s *Service) DeliverRoute(ctx context.Context, r store.NotificationRoute, kind Kind, p Payload) error {
	if s == nil || s.db == nil {
		return errors.New("notifications are not configured")
	}
	err := s.deliver(ctx, r, kind, p)
	now := s.now().UTC()
	if err != nil {
		_ = s.db.RecordNotificationRouteFailure(ctx, r.TenantID, r.ID, err.Error(), now)
		return err
	}
	_ = s.db.RecordNotificationRouteSuccess(ctx, r.TenantID, r.ID, now)
	return nil
}

func (s *Service) deliver(ctx context.Context, r store.NotificationRoute, kind Kind, p Payload) error {
	switch r.Kind {
	case RouteEmail:
		return s.deliverEmailList(ctx, r, p)
	case RouteSlack, RouteTeams, RouteWebhook:
		return s.deliverWebhook(ctx, r, kind, p)
	case RoutePagerDuty:
		return s.deliverPagerDuty(ctx, r, kind, p)
	}
	return fmt.Errorf("unknown route kind %q", r.Kind)
}

func (s *Service) deliverEmailList(ctx context.Context, r store.NotificationRoute, p Payload) error {
	if s.mail == nil {
		return errors.New("email is not configured on this deployment")
	}
	subject, body := s.singleEmail(store.Notification{Title: p.Title, Body: p.Body, Link: p.Link})
	var failed []string
	for _, to := range SplitAddresses(r.Destination) {
		if err := s.mail.Send(ctx, to, subject, body); err != nil {
			failed = append(failed, to+": "+err.Error())
		}
	}
	if len(failed) > 0 {
		return errors.New(strings.Join(failed, "; "))
	}
	return nil
}

// SplitAddresses turns the stored comma-separated list into addresses.
func SplitAddresses(list string) []string {
	var out []string
	for _, a := range strings.Split(list, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// text is the one-line-per-fact message a chat channel shows.
func (s *Service) text(p Payload) string {
	t := p.Title
	if p.Body != "" {
		t += "\n" + p.Body
	}
	if link := s.absolute(p.Link); link != "" {
		t += "\n" + link
	}
	return t
}

func (s *Service) deliverWebhook(ctx context.Context, r store.NotificationRoute, kind Kind, p Payload) error {
	var body any
	if r.Kind == RouteWebhook {
		body = map[string]any{
			"vendor": siem.Vendor, "product": siem.Product, "sent_at": s.now().UTC(),
			"kind": string(kind), "title": p.Title, "body": p.Body, "link": s.absolute(p.Link),
			"text": s.text(p),
		}
	} else {
		body = map[string]string{"text": s.text(p)}
	}
	var secret []byte
	if len(r.SecretSealed) > 0 {
		if s.sealer == nil {
			// Fail closed, the same as handleCreateTicket: a route configured
			// with a signing secret never goes out unsigned.
			return errors.New("no key encryption key is configured to sign this delivery")
		}
		opened, err := s.sealer.Open(ctx, r.SecretSealed)
		if err != nil {
			return fmt.Errorf("unseal signing secret: %w", err)
		}
		secret = opened
	}
	return s.post(ctx, r.Destination, body, secret)
}

func (s *Service) deliverPagerDuty(ctx context.Context, r store.NotificationRoute, kind Kind, p Payload) error {
	if len(r.SecretSealed) == 0 {
		return errors.New("this PagerDuty route has no routing key")
	}
	if s.sealer == nil {
		return errors.New("no key encryption key is configured to open the routing key")
	}
	key, err := s.sealer.Open(ctx, r.SecretSealed)
	if err != nil {
		return fmt.Errorf("unseal routing key: %w", err)
	}
	severity := "warning"
	switch kind {
	case IncidentCritical, EnforcementDisabled, AgentTamper:
		severity = "critical"
	case IncidentHigh, IncidentOverdue, RolloutHalted:
		severity = "error"
	case WeeklySummary:
		severity = "info"
	}
	body := map[string]any{
		"routing_key":  string(key),
		"event_action": "trigger",
		"dedup_key":    fmt.Sprintf("dlp-%s-%d", kind, s.now().Unix()),
		"payload": map[string]any{
			"summary":   p.Title,
			"source":    "dataspace-dlp",
			"severity":  severity,
			"component": string(kind),
			"custom_details": map[string]string{
				"detail": p.Body, "link": s.absolute(p.Link),
			},
		},
	}
	if link := s.absolute(p.Link); strings.HasPrefix(link, "http") {
		body["links"] = []map[string]string{{"href": link, "text": "Open in DSS ONE"}}
	}
	return s.post(ctx, PagerDutyEventsURL, body, nil)
}

// post is one signed JSON delivery, the ticketing package's CreateTicket
// mechanics: https (or http only on a private-reach deployment), the
// SSRF-guarded dialer, no redirects, a bounded response read.
func (s *Service) post(ctx context.Context, dest string, payload any, secret []byte) error {
	u, err := url.Parse(dest)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not a URL", dest)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && s.reach == siem.ReachPrivate) {
		return errors.New("destination must be https")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	client := &http.Client{
		Timeout: routeWriteTimeout,
		Transport: &http.Transport{
			DialContext:       s.reach.DialContext(routeDialTimeout),
			ForceAttemptHTTP2: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dest, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", siem.Vendor+"-"+siem.Product)
	if len(secret) > 0 {
		ts := strconv.FormatInt(s.now().Unix(), 10)
		mac := hmac.New(sha256.New, secret)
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
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("destination returned %s", resp.Status)
	}
	return nil
}
