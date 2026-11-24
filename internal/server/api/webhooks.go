package api

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Outbound webhooks: the Developers page's right column.
//
// Admin-only throughout, including the reads. Like the SIEM page this is a
// setting that makes the control plane connect outward to a tenant-typed
// address, and unlike it the list shows every notice that went out, which
// names incidents and devices an analyst can already see but an auditor's
// read-only brief does not extend to configuring.

// webhookEndpointRow is the console's view of an endpoint. Note what is
// absent: both sealed secrets. The plaintext is returned exactly once, by
// create and by rotate, in a field of their own.
type webhookEndpointRow struct {
	ID             string     `json:"id"`
	URL            string     `json:"url"`
	Events         []string   `json:"events"`
	Enabled        bool       `json:"enabled"`
	Failing        bool       `json:"failing"`
	LastDeliveryAt *time.Time `json:"last_delivery_at,omitempty"`
	LastStatus     *int       `json:"last_status,omitempty"`
	// PreviousValidUntil is set while a rotated-out secret still signs.
	PreviousValidUntil *time.Time `json:"previous_valid_until,omitempty"`
	CreatedBy          string     `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
}

func endpointRow(e store.WebhookEndpoint, now time.Time) webhookEndpointRow {
	row := webhookEndpointRow{
		ID: e.ID.String(), URL: e.URL, Events: e.Events, Enabled: e.Enabled, Failing: e.Failing,
		LastDeliveryAt: e.LastDeliveryAt, LastStatus: e.LastStatus,
		CreatedBy: e.CreatedByEmail, CreatedAt: e.CreatedAt,
	}
	if row.Events == nil {
		row.Events = []string{}
	}
	if len(e.PreviousSecretSealed) > 0 && e.PreviousValidUntil != nil && e.PreviousValidUntil.After(now) {
		row.PreviousValidUntil = e.PreviousValidUntil
	}
	return row
}

// webhookDeliveryRow is one line of "Recent deliveries". State is derived
// here rather than in the console so that the four shapes the two
// timestamps can take (see 0049_webhooks.sql) are named once.
type webhookDeliveryRow struct {
	ID         string `json:"id"`
	EndpointID string `json:"endpoint_id"`
	// Host is the receiver's host, which is how the table names it.
	Host  string `json:"host"`
	Event string `json:"event"`
	// State is delivered, retrying, parked, skipped or queued.
	State         string     `json:"state"`
	Attempt       int        `json:"attempt"`
	MaxAttempts   int        `json:"max_attempts"`
	Status        *int       `json:"status,omitempty"`
	Error         string     `json:"error,omitempty"`
	DurationMS    *int       `json:"duration_ms,omitempty"`
	NextAttemptAt *time.Time `json:"next_attempt_at,omitempty"`
	DeliveredAt   *time.Time `json:"delivered_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// webhookHost names a receiver the way the console and the audit log do:
// by host, never the full URL, which may carry a path token.
func webhookHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

func deliveryRow(d store.WebhookDelivery) webhookDeliveryRow {
	host := webhookHost(d.EndpointURL)
	state := "queued"
	switch {
	case d.DeliveredAt != nil:
		state = "delivered"
	case d.Attempt == 0 && d.NextAttemptAt == nil:
		state = "skipped"
	case d.NextAttemptAt == nil:
		state = "parked"
	case d.Attempt > 0:
		state = "retrying"
	}
	return webhookDeliveryRow{
		ID: d.ID.String(), EndpointID: d.EndpointID.String(), Host: host, Event: d.Event,
		State: state, Attempt: d.Attempt, MaxAttempts: webhooks.MaxAttempts,
		Status: d.Status, Error: d.Error, DurationMS: d.DurationMS,
		NextAttemptAt: d.NextAttemptAt, DeliveredAt: d.DeliveredAt, CreatedAt: d.CreatedAt,
	}
}

type webhookCreateRequest struct {
	URL    string   `json:"url"`
	Events []string `json:"events"`
}

func (s *Server) handleListWebhooks(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	endpoints, err := s.db.ListWebhookEndpoints(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := time.Now()
	rows := make([]webhookEndpointRow, 0, len(endpoints))
	for _, e := range endpoints {
		rows = append(rows, endpointRow(e, now))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"endpoints": rows,
		"events":    webhooks.Events,
	})
}

// handleCreateWebhook stores an endpoint and returns its signing secret --
// the only time it is ever shown. The URL is validated here, host resolved,
// so an address the worker would refuse is refused at the form.
func (s *Server) handleCreateWebhook(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req webhookCreateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "no key encryption key is configured")
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	if len(req.URL) > 2048 {
		writeError(w, r, http.StatusBadRequest, "url is too long")
		return
	}
	if err := s.webhooks.ValidateURL(r.Context(), req.URL); err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	events, err := normaliseWebhookEvents(req.Events)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}

	secret, err := webhooks.NewSecret()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(secret))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	saved, err := s.db.CreateWebhookEndpoint(r.Context(), store.WebhookEndpoint{
		TenantID: p.TenantID, URL: req.URL, SecretSealed: sealed, Events: events,
		CreatedBy: &p.UserID,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	saved.CreatedByEmail = p.Email

	// The URL and subscriptions are in the audit entry; the secret never is.
	s.auditOn(r, p, "webhook.create", "webhook_endpoint", saved.ID.String(), map[string]any{
		"url": saved.URL, "events": events,
	})
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"endpoint": endpointRow(saved, time.Now()),
		"secret":   secret,
	})
}

func normaliseWebhookEvents(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" || seen[e] {
			continue
		}
		if !webhooks.Known(e) {
			return nil, errors.New("unknown event " + e + "; choose from " + strings.Join(webhooks.Events, ", "))
		}
		seen[e] = true
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, errors.New("subscribe the endpoint to at least one event")
	}
	return out, nil
}

// webhookByID resolves the path id to the caller's own endpoint, writing
// 400 or 404 itself. Isolation is RLS: another tenant's id is simply absent.
func (s *Server) webhookByID(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) (store.WebhookEndpoint, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed endpoint id")
		return store.WebhookEndpoint{}, false
	}
	e, err := s.db.GetWebhookEndpoint(r.Context(), tenantID, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
		} else {
			s.fail(w, r, err)
		}
		return store.WebhookEndpoint{}, false
	}
	return e, true
}

func (s *Server) handleDeleteWebhook(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	e, ok := s.webhookByID(w, r, p.TenantID)
	if !ok {
		return
	}
	if err := s.db.DeleteWebhookEndpoint(r.Context(), p.TenantID, e.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "webhook.remove", "webhook_endpoint", e.ID.String(), map[string]any{"url": e.URL})
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": e.ID.String()})
}

// handleTestWebhook files a test notice and delivers it before answering, so
// "is this configured right?" is answered at the form.
func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	e, ok := s.webhookByID(w, r, p.TenantID)
	if !ok {
		return
	}
	id, err := s.webhooks.EnqueueTest(r.Context(), p.TenantID, e.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.attemptAndRespond(w, r, p, "webhook.test", id)
}

// attemptAndRespond delivers one notice now, records who asked and how it
// went, and answers with the outcome. The audit row is the point of the
// two buttons that call this: each makes the control plane connect
// outward to a tenant-typed address on an operator's say-so, which is
// exactly what the log is for.
func (s *Server) attemptAndRespond(w http.ResponseWriter, r *http.Request, p tenancy.Principal, action string, deliveryID uuid.UUID) {
	out, err := s.webhooks.Attempt(r.Context(), p.TenantID, deliveryID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.db.GetWebhookDelivery(r.Context(), p.TenantID, deliveryID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, action, "webhook_endpoint", d.EndpointID.String(), map[string]any{
		"delivery": d.ID.String(), "event": d.Event, "host": webhookHost(d.EndpointURL),
		"ok": out.OK, "status": out.Status, "error": out.Error,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok": out.OK, "status": out.Status, "error": out.Error,
		"delivery": deliveryRow(d),
	})
}

// handleRotateWebhookSecret mints a new secret and returns it once. The old
// one keeps signing (in a second header) for the grace window, so a receiver
// is updated at leisure rather than in a race with the next incident.
func (s *Server) handleRotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	e, ok := s.webhookByID(w, r, p.TenantID)
	if !ok {
		return
	}
	if s.sealer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "no key encryption key is configured")
		return
	}
	if !s.requireStepUp(w, r, p, "webhook.rotate_secret") {
		return
	}
	secret, err := webhooks.NewSecret()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sealed, err := s.sealer.Seal(r.Context(), []byte(secret))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	until := time.Now().Add(webhooks.PreviousSecretGrace).UTC()
	if err := s.db.RotateWebhookSecret(r.Context(), p.TenantID, e.ID, sealed, until); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "webhook.rotate", "webhook_endpoint", e.ID.String(), map[string]any{
		"url": e.URL, "previous_valid_until": until,
	})
	updated, err := s.db.GetWebhookEndpoint(r.Context(), p.TenantID, e.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"endpoint":             endpointRow(updated, time.Now()),
		"secret":               secret,
		"previous_valid_until": until,
	})
}

func (s *Server) handlePauseWebhook(w http.ResponseWriter, r *http.Request) {
	s.setWebhookEnabled(w, r, false)
}

func (s *Server) handleResumeWebhook(w http.ResponseWriter, r *http.Request) {
	s.setWebhookEnabled(w, r, true)
}

func (s *Server) setWebhookEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	e, ok := s.webhookByID(w, r, p.TenantID)
	if !ok {
		return
	}
	if err := s.db.SetWebhookEndpointEnabled(r.Context(), p.TenantID, e.ID, enabled); err != nil {
		s.fail(w, r, err)
		return
	}
	action := "webhook.pause"
	if enabled {
		action = "webhook.resume"
	}
	s.auditOn(r, p, action, "webhook_endpoint", e.ID.String(), map[string]any{"url": e.URL})
	updated, err := s.db.GetWebhookEndpoint(r.Context(), p.TenantID, e.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"endpoint": endpointRow(updated, time.Now())})
}

func (s *Server) handleListWebhookDeliveries(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	limit := queryLimit(r)
	if limit <= 0 {
		limit = 50
	}
	deliveries, err := s.db.ListWebhookDeliveries(r.Context(), p.TenantID, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]webhookDeliveryRow, 0, len(deliveries))
	for _, d := range deliveries {
		rows = append(rows, deliveryRow(d))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"deliveries": rows})
}

// handleRetryWebhookDelivery sends a failed, parked or skipped notice again,
// now, and answers with the outcome.
func (s *Server) handleRetryWebhookDelivery(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed delivery id")
		return
	}
	d, err := s.db.GetWebhookDelivery(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return
		}
		s.fail(w, r, err)
		return
	}
	if d.DeliveredAt != nil {
		writeError(w, r, http.StatusConflict, "already delivered")
		return
	}
	s.attemptAndRespond(w, r, p, "webhook.retry", d.ID)
}
