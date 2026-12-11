package siem

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Microsoft Sentinel, through the Azure Monitor Logs Ingestion API.
//
// Sentinel reads what is in its Log Analytics workspace, and the supported
// way for a product to write there is the Logs Ingestion API: a data
// collection endpoint (DCE) receives JSON arrays, a data collection rule
// (DCR) maps each named stream onto a custom table. The legacy HTTP Data
// Collector API (shared-key signed) is retired by Microsoft in 2026 and is
// not offered. Authentication is an Entra ID application's client
// credential: the application is granted "Monitoring Metrics Publisher" on
// the DCR, and nothing else, so the secret this product holds can write to
// those two tables and cannot read the workspace.
//
// Two streams: events (the same rows every other destination receives) and
// incidents (each incident's state whenever it changes). The DCR and table
// definitions ship in deploy/sentinel/ and the setup is
// docs/deploy/sentinel.md.
//
// Network rules are the webhook sink's -- the reach policy at connect time,
// no redirects, https except inside a customer's own network. A batch is
// split to stay under the API's one-megabyte request limit, and a
// throttled (429) or failing (5xx) request is retried with backoff inside
// the pass, honouring Retry-After, before the error is handed back to the
// forwarder -- which then records it on the destination and leaves the
// cursor where it was, exactly as for every other kind.

// KindSentinel is a Microsoft Sentinel (Logs Ingestion API) destination.
const KindSentinel = "sentinel"

// Default stream names, as the shipped DCR declares them.
const (
	SentinelEventsStream    = "Custom-DSSOneEvents_CL"
	SentinelIncidentsStream = "Custom-DSSOneIncidents_CL"
	sentinelAPIVersion      = "2023-01-01"
	sentinelScope           = "https://monitor.azure.com//.default"
)

// EntraAuthority is where client-credential tokens are requested. A
// variable so a test can point it at a fake, and so a sovereign-cloud build
// could; the public cloud is the only one this product is set up for.
var EntraAuthority = "https://login.microsoftonline.com"

// sentinelMaxBody keeps each request under the API's 1 MB limit, with room
// for the array brackets and the JSON escaping of the next record.
var sentinelMaxBody = 900 << 10

// sentinelAttempts and sentinelBackoff bound the retry inside one pass.
// The backoff is a variable so tests do not sleep.
var (
	sentinelAttempts = 4
	sentinelBackoff  = func(attempt int) time.Duration {
		return time.Duration(1<<uint(attempt-1)) * time.Second // 1s, 2s, 4s
	}
)

// sentinelMaxRetryAfter caps a server's Retry-After: a pass has a deadline,
// and a long one is better waited out by the next pass than inside this one.
const sentinelMaxRetryAfter = 30 * time.Second

// SentinelConfig is the non-secret half of a Sentinel destination. The
// client secret is the destination's sealed secret; the URL is the DCE's
// logs ingestion endpoint.
type SentinelConfig struct {
	// TenantID is the Entra ID directory (tenant) the application is in.
	TenantID string `json:"tenant_id"`
	// ClientID is the application (client) id.
	ClientID string `json:"client_id"`
	// DCRImmutableID is the rule's immutable id, "dcr-" and 32 hex digits.
	DCRImmutableID string `json:"dcr_immutable_id"`
	// EventsStream and IncidentsStream default to the shipped DCR's names.
	EventsStream    string `json:"events_stream,omitempty"`
	IncidentsStream string `json:"incidents_stream,omitempty"`
}

var (
	guidRe   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	dcrRe    = regexp.MustCompile(`^dcr-[0-9a-fA-F]{32}$`)
	streamRe = regexp.MustCompile(`^Custom-[A-Za-z0-9_]{1,100}$`)
)

// ParseSentinelConfig reads and checks a stored or submitted config, filling
// in the default stream names.
func ParseSentinelConfig(raw json.RawMessage) (SentinelConfig, error) {
	var c SentinelConfig
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &c); err != nil {
			return SentinelConfig{}, fmt.Errorf("siem: sentinel settings are not valid JSON")
		}
	}
	c.TenantID = strings.TrimSpace(c.TenantID)
	c.ClientID = strings.TrimSpace(c.ClientID)
	c.DCRImmutableID = strings.TrimSpace(c.DCRImmutableID)
	c.EventsStream = strings.TrimSpace(c.EventsStream)
	c.IncidentsStream = strings.TrimSpace(c.IncidentsStream)
	if c.EventsStream == "" {
		c.EventsStream = SentinelEventsStream
	}
	if c.IncidentsStream == "" {
		c.IncidentsStream = SentinelIncidentsStream
	}
	switch {
	case !guidRe.MatchString(c.TenantID):
		return c, fmt.Errorf("siem: the Entra directory (tenant) id must be a GUID")
	case !guidRe.MatchString(c.ClientID):
		return c, fmt.Errorf("siem: the application (client) id must be a GUID")
	case !dcrRe.MatchString(c.DCRImmutableID):
		return c, fmt.Errorf("siem: the data collection rule's immutable id looks like dcr- followed by 32 hex digits")
	case !streamRe.MatchString(c.EventsStream) || !streamRe.MatchString(c.IncidentsStream):
		return c, fmt.Errorf("siem: stream names start with Custom- (the DCR's streamDeclarations)")
	}
	return c, nil
}

type sentinelSink struct {
	hook   *webhookSink
	base   string // DCE endpoint, no trailing slash
	cfg    SentinelConfig
	secret string
}

func newSentinelSink(d Destination) (Sink, error) {
	if len(d.Secret) == 0 {
		return nil, fmt.Errorf("siem: a Sentinel destination needs its application's client secret")
	}
	cfg, err := ParseSentinelConfig(d.Config)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(strings.TrimSpace(d.URL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("siem: %q is not a URL", d.URL)
	}
	u.Path, u.RawQuery, u.Fragment = strings.TrimRight(u.Path, "/"), "", ""
	hook, err := newWebhookSink(Destination{Name: d.Name, URL: u.String(), Reach: d.Reach})
	if err != nil {
		return nil, err
	}
	return &sentinelSink{hook: hook.(*webhookSink), base: u.String(), cfg: cfg, secret: string(d.Secret)}, nil
}

// sentinelEvent is one row of DSSOneEvents_CL. Field names are the table's
// columns; keep deploy/sentinel/ in step with any change here.
type sentinelEvent struct {
	TimeGenerated     time.Time       `json:"TimeGenerated"`
	ReceivedAt        time.Time       `json:"ReceivedAt"`
	EventId           string          `json:"EventId"`
	RecordId          string          `json:"RecordId"`
	DeviceId          string          `json:"DeviceId"`
	IncidentId        string          `json:"IncidentId,omitempty"`
	Channel           string          `json:"Channel"`
	Operation         string          `json:"Operation"`
	ActorUser         string          `json:"ActorUser,omitempty"`
	ObjectPath        string          `json:"ObjectPath,omitempty"`
	Label             string          `json:"Label,omitempty"`
	Verdict           string          `json:"Verdict"`
	Enforced          bool            `json:"Enforced"`
	RiskScore         int             `json:"RiskScore"`
	Severity          int             `json:"Severity"`
	Detectors         map[string]int  `json:"Detectors"`
	Datasets          json.RawMessage `json:"Datasets,omitempty"`
	DestinationKind   string          `json:"DestinationKind,omitempty"`
	DestinationDetail string          `json:"DestinationDetail,omitempty"`
	// The sending mailbox the Outlook add-in claimed and nothing verified.
	// Its own column beside ActorUser, which an add-in event leaves empty:
	// an event that only names a claimed mailbox must not surface that
	// address as who did it.
	UnverifiedMailbox string `json:"UnverifiedMailbox,omitempty"`
	// The common envelope (PRD 50). EventSeverity is the event's own
	// severity word; Severity above is CEF's 0-10 number from the risk
	// score, kept as it was for rules already written against it.
	CorrelationId   string `json:"CorrelationId,omitempty"`
	EventSeverity   string `json:"EventSeverity,omitempty"`
	SourceComponent string `json:"SourceComponent,omitempty"`
	Os              string `json:"Os,omitempty"`
	OsVersion       string `json:"OsVersion,omitempty"`
	Provenance      string `json:"Provenance,omitempty"`
	AgentVersion    string `json:"AgentVersion,omitempty"`
	EnvelopeSchema  int    `json:"EnvelopeSchema,omitempty"`
	SourceHost      string `json:"SourceHost"`
	Vendor          string `json:"Vendor"`
	Product         string `json:"Product"`
}

// sentinelIncident is one row of DSSOneIncidents_CL: an incident's state at
// UpdatedAt.
type sentinelIncident struct {
	TimeGenerated time.Time  `json:"TimeGenerated"`
	IncidentId    string     `json:"IncidentId"`
	Status        string     `json:"Status"`
	Resolution    string     `json:"Resolution,omitempty"`
	Severity      string     `json:"Severity"`
	RiskScore     int        `json:"RiskScore"`
	Channel       string     `json:"Channel,omitempty"`
	DeviceId      string     `json:"DeviceId,omitempty"`
	Hostname      string     `json:"Hostname,omitempty"`
	UserRef       string     `json:"UserRef,omitempty"`
	PolicyName    string     `json:"PolicyName,omitempty"`
	FirstSeen     time.Time  `json:"FirstSeen"`
	LastSeen      time.Time  `json:"LastSeen"`
	EventCount    int        `json:"EventCount"`
	AssignedTo    string     `json:"AssignedTo,omitempty"`
	EscalatedAt   *time.Time `json:"EscalatedAt,omitempty"`
	ResolvedAt    *time.Time `json:"ResolvedAt,omitempty"`
	Tags          []string   `json:"Tags"`
	SourceHost    string     `json:"SourceHost"`
	Vendor        string     `json:"Vendor"`
	Product       string     `json:"Product"`
}

func (s *sentinelSink) Send(ctx context.Context, host string, events []store.Event) error {
	if len(events) == 0 {
		return nil
	}
	rows := make([]any, 0, len(events))
	for _, e := range events {
		det := decodeCounts(e.Matches)
		if det == nil {
			det = map[string]int{}
		}
		r := sentinelEvent{
			TimeGenerated: e.OccurredAt.UTC(), ReceivedAt: e.ReceivedAt.UTC(),
			EventId: e.EventID, RecordId: e.ID.String(), DeviceId: e.DeviceID.String(),
			Channel: e.Channel, Operation: e.Operation, ActorUser: e.ActorUser,
			ObjectPath: e.ObjectPath, Label: e.Label, Verdict: e.Verdict, Enforced: e.Enforced,
			RiskScore: e.RiskScore, Severity: Severity(e.RiskScore), Detectors: det,
			DestinationKind: e.DestinationKind, DestinationDetail: e.DestinationDetail,
			UnverifiedMailbox: e.UnverifiedMailbox,
			CorrelationId:     e.CorrelationID, EventSeverity: e.Severity,
			SourceComponent: e.SourceComponent, Os: e.OS, OsVersion: e.OSVersion,
			Provenance: e.Provenance, AgentVersion: e.AgentVersion, EnvelopeSchema: e.EnvelopeSchema,
			SourceHost: host, Vendor: Vendor, Product: Product,
		}
		if e.IncidentID != nil {
			r.IncidentId = e.IncidentID.String()
		}
		if len(e.Datasets) > 0 && string(e.Datasets) != "null" {
			r.Datasets = e.Datasets
		}
		rows = append(rows, r)
	}
	return s.upload(ctx, s.cfg.EventsStream, rows)
}

// SendIncidents delivers incidents' current state to the incidents stream.
func (s *sentinelSink) SendIncidents(ctx context.Context, host string, incidents []store.ForwardedIncident) error {
	if len(incidents) == 0 {
		return nil
	}
	rows := make([]any, 0, len(incidents))
	for _, i := range incidents {
		r := sentinelIncident{
			TimeGenerated: i.UpdatedAt.UTC(), IncidentId: i.ID.String(), Status: i.Status,
			Severity: i.Severity, RiskScore: i.RiskScore, Channel: i.Channel,
			Hostname: i.Hostname, UserRef: i.UserRef, PolicyName: i.PolicyName,
			FirstSeen: i.FirstSeen.UTC(), LastSeen: i.LastSeen.UTC(), EventCount: i.EventCount,
			AssignedTo: i.AssignedEmail, EscalatedAt: i.EscalatedAt, ResolvedAt: i.ResolvedAt,
			Tags: i.Tags, SourceHost: host, Vendor: Vendor, Product: Product,
		}
		if r.Tags == nil {
			r.Tags = []string{}
		}
		if i.Resolution != nil {
			r.Resolution = *i.Resolution
		}
		if i.DeviceID != nil {
			r.DeviceId = i.DeviceID.String()
		}
		rows = append(rows, r)
	}
	return s.upload(ctx, s.cfg.IncidentsStream, rows)
}

// upload sends rows to one stream, split into requests under the size limit.
func (s *sentinelSink) upload(ctx context.Context, stream string, rows []any) error {
	endpoint := fmt.Sprintf("%s/dataCollectionRules/%s/streams/%s?api-version=%s",
		s.base, url.PathEscape(s.cfg.DCRImmutableID), url.PathEscape(stream), sentinelAPIVersion)

	var chunk []json.RawMessage
	size := 2
	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		var body bytes.Buffer
		body.WriteByte('[')
		for i, r := range chunk {
			if i > 0 {
				body.WriteByte(',')
			}
			body.Write(r)
		}
		body.WriteByte(']')
		chunk, size = chunk[:0], 2
		return s.post(ctx, endpoint, body.Bytes())
	}
	for _, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if len(b)+3 > sentinelMaxBody {
			// One event this large means a path or a detail far past what
			// ingest accepts; refusing it here is better than the API
			// refusing the whole batch it sits in forever.
			return fmt.Errorf("siem: one Sentinel record is %d bytes, over the request limit", len(b))
		}
		if size+len(b)+1 > sentinelMaxBody {
			if err := flush(); err != nil {
				return err
			}
		}
		chunk = append(chunk, b)
		size += len(b) + 1
	}
	return flush()
}

// post sends one request, retrying a throttled or failing service with
// backoff and a rejected token once with a fresh one.
func (s *sentinelSink) post(ctx context.Context, endpoint string, body []byte) error {
	var last error
	refreshed := false
	for attempt := 1; attempt <= sentinelAttempts; attempt++ {
		token, err := s.token(ctx)
		if err != nil {
			return err
		}
		retry, wait, err := s.postOnce(ctx, endpoint, body, token)
		if err == nil {
			return nil
		}
		last = err
		if errors.Is(err, errSentinelUnauthorized) && !refreshed {
			// A token revoked or rotated under us: drop it and try once
			// with a fresh one, before treating it as the credential's fault.
			sentinelTokens.forget(s.cacheKey())
			refreshed = true
			attempt--
			continue
		}
		if !retry || attempt == sentinelAttempts {
			break
		}
		if wait <= 0 {
			wait = sentinelBackoff(attempt)
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return last
}

var errSentinelUnauthorized = errors.New("siem: Sentinel refused the access token")

func (s *sentinelSink) postOnce(ctx context.Context, endpoint string, body []byte, token string) (retry bool, wait time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", Vendor+"-"+Product)

	resp, err := s.hook.client.Do(req)
	if err != nil {
		var nerr net.Error
		// A connection that failed or timed out is worth another try; one
		// the guard refused is not.
		return errors.As(err, &nerr) || errors.Is(err, io.ErrUnexpectedEOF), 0, fmt.Errorf("siem: Sentinel: %w", err)
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode < 300 {
		return false, 0, nil
	}

	msg := azureError(reply)
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return false, 0, fmt.Errorf("%w (%s)%s", errSentinelUnauthorized, resp.Status, msg)
	case resp.StatusCode == http.StatusForbidden:
		return false, 0, fmt.Errorf("siem: Sentinel refused the batch (%s)%s -- grant the application Monitoring Metrics Publisher on the data collection rule", resp.Status, msg)
	case resp.StatusCode == http.StatusNotFound:
		return false, 0, fmt.Errorf("siem: Sentinel has no such rule or stream (%s)%s -- check the DCR immutable id and stream names", resp.Status, msg)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return true, retryAfter(resp.Header.Get("Retry-After")), fmt.Errorf("siem: Sentinel returned %s%s", resp.Status, msg)
	}
	return false, 0, fmt.Errorf("siem: Sentinel refused the batch (%s)%s", resp.Status, msg)
}

// azureError pulls the message out of Azure's {"error":{"code","message"}}.
func azureError(reply []byte) string {
	var r struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(reply, &r) == nil && (r.Error.Code != "" || r.Error.Message != "") {
		return ": " + strings.TrimSpace(r.Error.Code+" "+r.Error.Message)
	}
	if t := strings.TrimSpace(string(reply)); t != "" && len(t) < 300 {
		return ": " + t
	}
	return ""
}

func retryAfter(h string) time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && n > 0 {
		d := time.Duration(n) * time.Second
		if d > sentinelMaxRetryAfter {
			d = sentinelMaxRetryAfter
		}
		return d
	}
	return 0
}

func (s *sentinelSink) Close() error { return s.hook.Close() }

// --- Entra ID client-credential tokens -------------------------------------

// sentinelTokens caches tokens across passes: the forwarder builds a sink
// per pass, every ten seconds, and asking Entra for a token that often
// would be the busiest thing this product does to Microsoft.
var sentinelTokens = &tokenCache{m: map[string]cachedToken{}}

type cachedToken struct {
	token string
	until time.Time
}

type tokenCache struct {
	mu sync.Mutex
	m  map[string]cachedToken
}

func (c *tokenCache) get(k string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.m[k]
	if !ok || time.Now().After(t.until) {
		return "", false
	}
	return t.token, true
}

func (c *tokenCache) put(k, token string, until time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[k] = cachedToken{token: token, until: until}
}

func (c *tokenCache) forget(k string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, k)
}

// cacheKey identifies a credential without holding it: a hash of the
// authority, directory, application and secret, so a rotated secret gets a
// fresh token rather than the old secret's.
func (s *sentinelSink) cacheKey() string {
	h := sha256.Sum256([]byte(EntraAuthority + "\x00" + s.cfg.TenantID + "\x00" + s.cfg.ClientID + "\x00" + s.secret))
	return hex.EncodeToString(h[:])
}

func (s *sentinelSink) token(ctx context.Context) (string, error) {
	key := s.cacheKey()
	if t, ok := sentinelTokens.get(key); ok {
		return t, nil
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {s.cfg.ClientID},
		"client_secret": {s.secret},
		"scope":         {sentinelScope},
	}
	tokenURL := strings.TrimRight(EntraAuthority, "/") + "/" + url.PathEscape(s.cfg.TenantID) + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", Vendor+"-"+Product)
	resp, err := s.hook.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("siem: Entra ID token request: %w", err)
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	var r struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(reply, &r)
	if resp.StatusCode >= 300 || r.AccessToken == "" {
		// Entra's description leads with an AADSTS code that says exactly
		// what is wrong (bad secret, expired secret, unknown application).
		// The first line is enough and carries no secret.
		desc := r.Description
		if i := strings.IndexAny(desc, "\r\n"); i > 0 {
			desc = desc[:i]
		}
		if r.Error == "" {
			r.Error = resp.Status
		}
		return "", fmt.Errorf("siem: Entra ID refused the client credential: %s %s", r.Error, strings.TrimSpace(desc))
	}
	life := time.Duration(r.ExpiresIn) * time.Second
	if life <= 0 {
		life = 30 * time.Minute
	}
	sentinelTokens.put(key, r.AccessToken, time.Now().Add(sentinelTokenCacheFor(life)))
	return r.AccessToken, nil
}

// sentinelTokenRenewMargin is how early a cached token is renewed, so one
// never expires mid-pass.
const sentinelTokenRenewMargin = 5 * time.Minute

// sentinelTokenCacheFor is how long a token with the given lifetime is
// cached: renewed the margin early, but never for less than half its life --
// a token issued for under five minutes would otherwise be cached already
// expired and every send would fetch a new one.
func sentinelTokenCacheFor(life time.Duration) time.Duration {
	return max(life-sentinelTokenRenewMargin, life/2)
}
