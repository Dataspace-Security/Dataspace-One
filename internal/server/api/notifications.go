package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Notifications: what reaches a person, where, and how often; and, for an
// admin, the channels the whole workspace shares.
//
// The /me/ routes are open to every role. An auditor who can read the
// console can decide what emails them; there is nothing here about anyone
// else. The /notification-routes routes are admin-only: a route reaches a
// channel other people read, which is a tenant-wide decision, the same
// reasoning handlePutTicketingDestination already gives.

// --- Personal preferences ---------------------------------------------------

// channelJSON says whether a delivery channel exists on this deployment.
// Only email does today; push and slack_dm are reported so the console can
// show them disabled rather than hide a plan.
type channelJSON struct {
	Available bool   `json:"available"`
	Detail    string `json:"detail,omitempty"`
}

type preferenceRow struct {
	Kind    string `json:"kind"`
	Label   string `json:"label"`
	Note    string `json:"note"`
	Email   bool   `json:"email"`
	Push    bool   `json:"push"`
	SlackDM bool   `json:"slack_dm"`
	Timing  string `json:"timing"`
	Locked  bool   `json:"locked"`
}

type preferencesResponse struct {
	Email       string                 `json:"email"`
	Channels    map[string]channelJSON `json:"channels"`
	Preferences []preferenceRow        `json:"preferences"`
}

type preferencesRequest struct {
	Preferences []struct {
		Kind    string `json:"kind"`
		Email   bool   `json:"email"`
		Push    bool   `json:"push"`
		SlackDM bool   `json:"slack_dm"`
		Timing  string `json:"timing"`
	} `json:"preferences"`
}

func (s *Server) channels(p tenancy.Principal) map[string]channelJSON {
	email := channelJSON{Available: s.mailer != nil, Detail: p.Email + " · verified"}
	if s.mailer == nil {
		email.Detail = p.Email + " · email is not configured on this deployment"
	}
	return map[string]channelJSON{
		"email":    email,
		"push":     {Available: false, Detail: "Not available yet"},
		"slack_dm": {Available: false, Detail: "Not available yet"},
	}
}

// preferencesFor merges what a person saved with the catalogue defaults,
// in catalogue order, with the locked rule applied.
func (s *Server) preferencesFor(r *http.Request, p tenancy.Principal) (preferencesResponse, error) {
	saved, err := s.db.NotificationPreferences(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		return preferencesResponse{}, err
	}
	byKind := map[string]store.NotificationPreference{}
	for _, sp := range saved {
		byKind[sp.Kind] = sp
	}
	out := preferencesResponse{Email: p.Email, Channels: s.channels(p), Preferences: []preferenceRow{}}
	for _, d := range notify.Catalog {
		row := preferenceRow{
			Kind: string(d.Kind), Label: d.Label, Note: d.Note,
			Email: d.DefaultEmail, Timing: d.DefaultTiming, Locked: d.Locked,
		}
		if sp, ok := byKind[string(d.Kind)]; ok {
			row.Email, row.Push, row.SlackDM, row.Timing = sp.Email, sp.Push, sp.SlackDM, sp.Timing
		}
		if d.Locked {
			row.Email, row.Timing = true, notify.TimingInstant
		}
		out.Preferences = append(out.Preferences, row)
	}
	return out, nil
}

// handleGetNotificationPreferences returns the caller's own grid.
//
// GET /api/v1/me/notification-preferences
func (s *Server) handleGetNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	out, err := s.preferencesFor(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// handleSetNotificationPreferences saves the rows sent. Rows not sent are
// left alone, so a form that flipped one switch sends one row.
//
// PUT /api/v1/me/notification-preferences
func (s *Server) handleSetNotificationPreferences(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	var req preferencesRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if len(req.Preferences) == 0 || len(req.Preferences) > len(notify.Catalog) {
		writeError(w, r, http.StatusBadRequest, "preferences must list between 1 and 8 rows")
		return
	}

	var rows []store.NotificationPreference
	for _, in := range req.Preferences {
		def, ok := notify.Lookup(in.Kind)
		if !ok {
			writeError(w, r, http.StatusBadRequest, "unknown notification kind: "+in.Kind)
			return
		}
		if !notify.ValidTiming(in.Timing) {
			writeError(w, r, http.StatusBadRequest, "timing must be instant, hourly or daily")
			return
		}
		// Channels that do not exist yet cannot be switched on. The console
		// renders them disabled; this is the server saying the same thing.
		if in.Push {
			writeError(w, r, http.StatusBadRequest, "push notifications are not available yet")
			return
		}
		if in.SlackDM {
			writeError(w, r, http.StatusBadRequest, "Slack DM is not available yet")
			return
		}
		row := store.NotificationPreference{
			UserID: p.UserID, Kind: in.Kind, Email: in.Email, Push: false, SlackDM: false, Timing: in.Timing,
		}
		if def.Locked {
			if !in.Email {
				writeError(w, r, http.StatusBadRequest, "Assigned incidents need at least one channel.")
				return
			}
			row.Timing = notify.TimingInstant
		}
		rows = append(rows, row)
	}

	if err := s.db.SetNotificationPreferences(r.Context(), p.TenantID, p.UserID, rows); err != nil {
		s.fail(w, r, err)
		return
	}

	changed := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		changed = append(changed, map[string]any{"kind": row.Kind, "email": row.Email, "timing": row.Timing})
	}
	s.auditOn(r, p, "notification_preferences.update", "user", p.UserID.String(), map[string]any{
		"preferences": changed,
	})

	out, err := s.preferencesFor(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// --- Quiet hours ------------------------------------------------------------

type quietHoursJSON struct {
	Enabled          bool   `json:"enabled"`
	FromMinute       int    `json:"from_minute"`
	ToMinute         int    `json:"to_minute"`
	Timezone         string `json:"timezone"`
	CriticalOverride bool   `json:"critical_override"`
}

func quietHoursOut(q store.QuietHours) quietHoursJSON {
	return quietHoursJSON{
		Enabled: q.Enabled, FromMinute: q.FromMinute, ToMinute: q.ToMinute,
		Timezone: q.Timezone, CriticalOverride: q.CriticalOverride,
	}
}

// defaultQuietHours is what a person who never set any sees: off, 22:00 to
// 07:30, in the tenant's own working-hours timezone -- the one timezone the
// deployment already knows about them -- and the critical override on.
func (s *Server) defaultQuietHours(r *http.Request, p tenancy.Principal) store.QuietHours {
	q := store.QuietHours{Enabled: false, FromMinute: 22 * 60, ToMinute: 7*60 + 30, Timezone: "UTC", CriticalOverride: true}
	if wh, err := s.db.WorkingHours(r.Context(), p.TenantID); err == nil && wh.Timezone != "" {
		q.Timezone = wh.Timezone
	}
	return q
}

// GET /api/v1/me/quiet-hours
func (s *Server) handleGetQuietHours(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	q, found, err := s.db.QuietHoursFor(r.Context(), p.TenantID, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !found {
		q = s.defaultQuietHours(r, p)
	}
	writeJSON(w, r, http.StatusOK, quietHoursOut(q))
}

// PUT /api/v1/me/quiet-hours
func (s *Server) handleSetQuietHours(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	var req quietHoursJSON
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if req.FromMinute < 0 || req.FromMinute > 1439 || req.ToMinute < 0 || req.ToMinute > 1439 {
		writeError(w, r, http.StatusBadRequest, "from_minute and to_minute are minutes within a day")
		return
	}
	if req.Timezone == "" {
		req.Timezone = s.defaultQuietHours(r, p).Timezone
	}
	if _, err := time.LoadLocation(req.Timezone); err != nil {
		writeError(w, r, http.StatusBadRequest, "unknown timezone")
		return
	}
	q := store.QuietHours{
		Enabled: req.Enabled, FromMinute: req.FromMinute, ToMinute: req.ToMinute,
		Timezone: req.Timezone, CriticalOverride: req.CriticalOverride,
	}
	if err := s.db.SetQuietHours(r.Context(), p.TenantID, p.UserID, q); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "quiet_hours.update", "user", p.UserID.String(), map[string]any{
		"enabled": q.Enabled, "from_minute": q.FromMinute, "to_minute": q.ToMinute,
		"timezone": q.Timezone, "critical_override": q.CriticalOverride,
	})
	writeJSON(w, r, http.StatusOK, quietHoursOut(q))
}

// --- The feed and the test button ------------------------------------------

// POST /api/v1/me/notifications/test sends the caller one email, so they
// can see what a notice looks like and that the relay reaches them.
func (s *Server) handleTestNotificationEmail(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if s.mailer == nil {
		writeError(w, r, http.StatusServiceUnavailable, "email is not configured on this deployment")
		return
	}
	subject := "[DSS ONE] Test notification"
	body := fmt.Sprintf(
		"This is a test you asked for from the Notifications page, signed in as %s.\n\n"+
			"A real notice names who, which device, which channel and the risk band, "+
			"with a link into the console -- never a file name, a matched value or evidence.\n\n"+
			"Nothing has happened and nothing needs doing.", p.Email)
	if err := s.mailer.Send(r.Context(), p.Email, subject, body); err != nil {
		s.log.Warn("test notification email failed", "to", p.Email, "err", err)
		writeError(w, r, http.StatusBadGateway, "the email relay refused the message")
		return
	}
	s.auditOn(r, p, "notifications.test_email", "user", p.UserID.String(), map[string]any{"to": p.Email})
	writeJSON(w, r, http.StatusOK, map[string]any{"sent": true, "to": p.Email})
}

type notificationJSON struct {
	ID             uuid.UUID  `json:"id"`
	Kind           string     `json:"kind"`
	Title          string     `json:"title"`
	Body           string     `json:"body,omitempty"`
	Link           string     `json:"link,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	ReadAt         *time.Time `json:"read_at,omitempty"`
	KindClass      string     `json:"kind_class,omitempty"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
}

// GET /api/v1/me/notifications?unread=1&limit=20 -- what the bell shows.
func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	q := r.URL.Query()
	unreadOnly := q.Get("unread") == "1" || q.Get("unread") == "true"
	limit, _ := strconv.Atoi(q.Get("limit"))
	// Filters and per-tab counts (gaps-p3, GA4): kind, category, since, before.
	filter, ok := notificationFilterOf(w, r, unreadOnly, limit)
	if !ok {
		return
	}
	feed, err := s.db.FilteredNotifications(r.Context(), p.TenantID, p.UserID, filter)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows, unread := feed.Rows, feed.Unread
	out := make([]notificationJSON, 0, len(rows))
	for _, n := range rows {
		out = append(out, notificationJSON{
			ID: n.ID, Kind: n.Kind, Title: n.Title, Body: n.Body, Link: n.Link,
			CreatedAt: n.CreatedAt, ReadAt: n.ReadAt,
			KindClass: n.KindClass, AcknowledgedAt: n.AcknowledgedAt,
		})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"notifications": out, "unread": unread,
		"unread_by_category": unreadByCategory(feed.UnreadByKind), "matching": feed.Matching,
	})
}

// POST /api/v1/me/notifications/read  {"ids": [...]} or {"all": true}
//
// Not audited: opening the bell is not a governance event, and a row per
// click would bury the entries the log exists for.
func (s *Server) handleMarkNotificationsRead(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	var req struct {
		IDs []uuid.UUID `json:"ids"`
		All bool        `json:"all"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if !req.All && len(req.IDs) == 0 {
		writeError(w, r, http.StatusBadRequest, "ids or all is required")
		return
	}
	ids, err := s.db.MarkNotificationsRead(r.Context(), p.TenantID, p.UserID, req.IDs, req.All, time.Now().UTC())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The ids let the console undo exactly what was marked.
	writeJSON(w, r, http.StatusOK, map[string]any{"marked": len(ids), "ids": ids})
}

// maxUnreadIDs bounds one mark-unread request: an undo of "Mark all read"
// sends back what that marked.
const maxUnreadIDs = 10000

// POST /api/v1/me/notifications/unread {"ids": [...]} puts the caller's own
// notices back to unread: a row's "Mark unread", and the Undo after "Mark
// all read" (N4). Personal state, like marking read, so not audited.
func (s *Server) handleMarkNotificationsUnread(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	var req struct {
		IDs []uuid.UUID `json:"ids"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if len(req.IDs) == 0 {
		writeError(w, r, http.StatusBadRequest, "ids is required")
		return
	}
	if len(req.IDs) > maxUnreadIDs {
		writeError(w, r, http.StatusBadRequest, fmt.Sprintf("at most %d notifications at a time", maxUnreadIDs))
		return
	}
	n, err := s.db.MarkNotificationsUnread(r.Context(), p.TenantID, p.UserID, req.IDs)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"marked_unread": n})
}

// POST /api/v1/me/notifications/{id}/acknowledge acknowledges an event alert
// for the caller. Condition alerts cannot be acknowledged; this returns 409
// when the notification is a condition.
func (s *Server) handleAcknowledgeNotification(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed notification id")
		return
	}
	now := time.Now().UTC()
	err = s.db.AcknowledgeNotification(r.Context(), p.TenantID, p.UserID, id, p.UserID, now)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusConflict, "this alert cannot be acknowledged")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "notification.acknowledged", "notification", id.String(), nil)
	writeJSON(w, r, http.StatusOK, map[string]any{"acknowledged_at": now})
}

// --- Workspace routing ------------------------------------------------------

type routeJSON struct {
	ID             uuid.UUID  `json:"id"`
	Kind           string     `json:"kind"`
	Destination    string     `json:"destination"`
	Events         []string   `json:"events"`
	Enabled        bool       `json:"enabled"`
	Failing        bool       `json:"failing"`
	LastDeliveryAt *time.Time `json:"last_delivery_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	LastErrorAt    *time.Time `json:"last_error_at,omitempty"`
	Signed         bool       `json:"signed"`
	CreatedAt      time.Time  `json:"created_at"`
}

func routeOut(r store.NotificationRoute) routeJSON {
	events := r.Events
	if events == nil {
		events = []string{}
	}
	return routeJSON{
		ID: r.ID, Kind: r.Kind, Destination: r.Destination, Events: events, Enabled: r.Enabled,
		Failing: r.Failing, LastDeliveryAt: r.LastDeliveryAt, LastError: r.LastError, LastErrorAt: r.LastErrorAt,
		Signed: len(r.SecretSealed) > 0, CreatedAt: r.CreatedAt,
	}
}

type routeRequest struct {
	Kind        string   `json:"kind"`
	Destination string   `json:"destination"`
	Events      []string `json:"events"`
	// Secret signs webhook-shaped deliveries; RoutingKey is PagerDuty's
	// Events API key. Both are stored sealed and never returned.
	Secret     string `json:"secret"`
	RoutingKey string `json:"routing_key"`
}

// GET /api/v1/notification-routes
func (s *Server) handleListNotificationRoutes(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	routes, err := s.db.ListNotificationRoutes(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]routeJSON, 0, len(routes))
	for _, rt := range routes {
		out = append(out, routeOut(rt))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"routes": out})
}

// cleanRouteEvents keeps known event kinds, once each, in the order given.
func cleanRouteEvents(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("pick at least one event for this route")
	}
	seen := map[string]bool{}
	var events []string
	for _, e := range in {
		if _, ok := notify.Lookup(e); !ok {
			return nil, errors.New("unknown event kind: " + e)
		}
		if !seen[e] {
			seen[e] = true
			events = append(events, e)
		}
	}
	return events, nil
}

// validateRoute checks a route before it is stored -- in the form, not
// from a last-error field ten minutes later, the same reasoning
// validateTicketing gives. Returns the route and the secret to seal.
func (s *Server) validateRoute(ctx context.Context, req routeRequest) (store.NotificationRoute, []byte, error) {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if !notify.ValidRouteKind(kind) {
		return store.NotificationRoute{}, nil, errors.New("kind must be slack, teams, email, webhook, pagerduty or sms")
	}
	events, err := cleanRouteEvents(req.Events)
	if err != nil {
		return store.NotificationRoute{}, nil, err
	}
	route := store.NotificationRoute{Kind: kind, Events: events, Enabled: true}
	dest := strings.TrimSpace(req.Destination)
	if dest == "" {
		return store.NotificationRoute{}, nil, errors.New("destination is required")
	}

	switch kind {
	case notify.RouteEmail:
		addrs := notify.SplitAddresses(dest)
		if len(addrs) == 0 || len(addrs) > 20 {
			return store.NotificationRoute{}, nil, errors.New("an email route lists between 1 and 20 addresses")
		}
		for _, a := range addrs {
			if _, err := mail.ParseAddress(a); err != nil {
				return store.NotificationRoute{}, nil, errors.New("invalid email address: " + a)
			}
		}
		route.Destination = strings.Join(addrs, ", ")
		return route, nil, nil

	case notify.RouteSMS:
		// SMS destinations are phone numbers or email-to-SMS addresses.
		if dest == "" {
			return store.NotificationRoute{}, nil, errors.New("an SMS route needs a destination phone number or gateway address")
		}
		route.Destination = dest
		return route, nil, nil

	case notify.RoutePagerDuty:
		if len(dest) > 100 {
			return store.NotificationRoute{}, nil, errors.New("the PagerDuty service name is at most 100 characters")
		}
		key := strings.TrimSpace(req.RoutingKey)
		if len(key) < 8 || len(key) > 128 {
			return store.NotificationRoute{}, nil, errors.New("a PagerDuty route needs its Events API v2 routing key")
		}
		route.Destination = dest
		return route, []byte(key), nil
	}

	// slack, teams, webhook: an incoming-webhook URL.
	u, err := url.Parse(dest)
	if err != nil || u.Host == "" {
		return store.NotificationRoute{}, nil, errors.New("destination is not a URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && s.siemReach == siem.ReachPrivate) {
		return store.NotificationRoute{}, nil, errors.New("destination must be https")
	}
	// The same check an outbound webhook gets, resolution included: a
	// hostname that points into a private range is refused here, at the
	// form, not discovered by the dialer's guard on the first delivery.
	if err := s.webhooks.ValidateURL(ctx, dest); err != nil {
		return store.NotificationRoute{}, nil, errors.New(routeURLMessage(err))
	}
	route.Destination = dest
	var secret []byte
	if req.Secret != "" {
		secret = []byte(req.Secret)
	}
	return route, secret, nil
}

// routeURLMessage words a refused webhook URL for the route form. The
// shared checks speak of "url" and carry the SIEM guard's "siem: " prefix,
// which named the wrong feature here ("...: siem: 127.0.0.1 is a loopback
// address"); this form calls the field "destination".
func routeURLMessage(err error) string {
	msg := strings.ReplaceAll(err.Error(), "siem: ", "")
	if rest, ok := strings.CutPrefix(msg, "url "); ok {
		msg = "the destination " + rest
	}
	return msg
}

// POST /api/v1/notification-routes
func (s *Server) handleCreateNotificationRoute(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req routeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	route, secret, err := s.validateRoute(r.Context(), req)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	route.TenantID = p.TenantID
	if len(secret) > 0 {
		if s.sealer == nil {
			writeError(w, r, http.StatusServiceUnavailable, "no key encryption key is configured")
			return
		}
		sealed, err := s.sealer.Seal(r.Context(), secret)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		route.SecretSealed = sealed
	}

	saved, err := s.db.CreateNotificationRoute(r.Context(), route, &p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "notification_route.create", "notification_route", saved.ID.String(), map[string]any{
		"kind": saved.Kind, "destination": saved.Destination, "events": saved.Events,
		"signed": len(saved.SecretSealed) > 0,
	})
	writeJSON(w, r, http.StatusCreated, routeOut(saved))
}

// PUT /api/v1/notification-routes/{id} replaces the events. The destination
// and the secret stay.
func (s *Server) handleUpdateNotificationRouteEvents(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	route, ok := s.routeFromPath(w, r, p)
	if !ok {
		return
	}
	var req struct {
		Events []string `json:"events"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	events, err := cleanRouteEvents(req.Events)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.db.SetNotificationRouteEvents(r.Context(), p.TenantID, route.ID, events)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "notification_route.events", "notification_route", route.ID.String(), map[string]any{
		"kind": route.Kind, "destination": route.Destination, "events": saved.Events,
	})
	writeJSON(w, r, http.StatusOK, routeOut(saved))
}

func (s *Server) routeFromPath(w http.ResponseWriter, r *http.Request, p tenancy.Principal) (store.NotificationRoute, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed route id")
		return store.NotificationRoute{}, false
	}
	route, err := s.db.GetNotificationRoute(r.Context(), p.TenantID, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "not found")
			return store.NotificationRoute{}, false
		}
		s.fail(w, r, err)
		return store.NotificationRoute{}, false
	}
	return route, true
}

// DELETE /api/v1/notification-routes/{id}  {"reason": "..."} (optional body)
func (s *Server) handleDeleteNotificationRoute(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	route, ok := s.routeFromPath(w, r, p)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed body")
			return
		}
	}
	if err := s.db.DeleteNotificationRoute(r.Context(), p.TenantID, route.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "notification_route.delete", "notification_route", route.ID.String(), map[string]any{
		"kind": route.Kind, "destination": route.Destination, "reason": req.Reason,
	})
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/v1/notification-routes/{id}/test sends a synthetic notice the
// same way a real one would go, and records the outcome on the route.
func (s *Server) handleTestNotificationRoute(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	route, ok := s.routeFromPath(w, r, p)
	if !ok {
		return
	}
	kind := notify.IncidentHigh
	if len(route.Events) > 0 {
		kind = notify.Kind(route.Events[0])
	}
	err := s.notify.DeliverRoute(r.Context(), route, kind, notify.Payload{
		Title: "Test notification from DSS ONE",
		Body:  fmt.Sprintf("Sent by %s to check this route reaches you. Nothing has happened.", p.Email),
		Link:  "/notifications",
	})
	detail := map[string]any{"kind": route.Kind, "destination": route.Destination, "ok": err == nil}
	if err != nil {
		detail["error"] = err.Error()
	}
	s.auditOn(r, p, "notification_route.test", "notification_route", route.ID.String(), detail)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"delivered": true})
}

// POST /api/v1/notification-routes/{id}/pause and /resume
func (s *Server) handlePauseNotificationRoute(w http.ResponseWriter, r *http.Request) {
	s.setRouteEnabled(w, r, false)
}

func (s *Server) handleResumeNotificationRoute(w http.ResponseWriter, r *http.Request) {
	s.setRouteEnabled(w, r, true)
}

func (s *Server) setRouteEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	route, ok := s.routeFromPath(w, r, p)
	if !ok {
		return
	}
	if err := s.db.SetNotificationRouteEnabled(r.Context(), p.TenantID, route.ID, enabled); err != nil {
		s.fail(w, r, err)
		return
	}
	action := "notification_route.pause"
	if enabled {
		action = "notification_route.resume"
	}
	s.auditOn(r, p, action, "notification_route", route.ID.String(), map[string]any{
		"kind": route.Kind, "destination": route.Destination,
	})
	updated, err := s.db.GetNotificationRoute(r.Context(), p.TenantID, route.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, routeOut(updated))
}

// --- Emission from the console's own handlers -------------------------------

// notifyAssigned tells the new assignee. Called after AssignIncident has
// succeeded; a failure to describe the incident is logged, not surfaced,
// since the assignment itself already happened.
func (s *Server) notifyAssigned(r *http.Request, p tenancy.Principal, incidentID, to uuid.UUID) {
	inc, err := s.db.GetIncident(r.Context(), p.TenantID, incidentID)
	if err != nil {
		s.log.Warn("notify assignee: load incident failed", "incident", incidentID, "err", err)
		return
	}
	host := ""
	if inc.DeviceID != nil {
		host = s.db.DeviceHostname(r.Context(), p.TenantID, *inc.DeviceID)
	}
	s.notify.Emit(r.Context(), p.TenantID, notify.IncidentAssigned, notify.Payload{
		Title: "Incident assigned to you",
		Body: fmt.Sprintf("%s assigned you a %s-severity incident: %s. Risk %s (%d).",
			p.Email, inc.Severity, notify.DescribeSubject(inc.UserRef, inc.Channel, host),
			notify.RiskBand(inc.RiskScore), inc.RiskScore),
		Link:      notify.IncidentLink(incidentID),
		Recipient: &to,
	})
}

// GET /api/v1/notifications/deliveries lists per-message email/SMS/webhook
// delivery attempts for the workspace (G-73).
func (s *Server) handleListNotificationDeliveries(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var notifID *uuid.UUID
	if raw := strings.TrimSpace(r.URL.Query().Get("notification_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed notification_id")
			return
		}
		notifID = &id
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.db.ListNotificationDeliveries(r.Context(), p.TenantID, notifID, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.NotificationDelivery{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"deliveries": rows})
}
