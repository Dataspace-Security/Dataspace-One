package ticketing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/dataspace-security/dssone/internal/server/breaker"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

// Native destinations: ServiceNow and Jira, spoken to directly.
//
// The webhook (ticketing.go) stays for everything else and for teams that
// already route through middleware. A native destination does what a
// webhook cannot: it gets the record's key back, so the incident links to
// it, and it reads the record's state back, so a ticket closed there
// resolves or annotates the incident here.
//
// # Reading state back: polling, not their webhooks
//
// Both products can call out when a record changes (a ServiceNow business
// rule with an outbound REST message; a Jira webhook). This polls instead,
// for three reasons:
//
//   - The customer-hosted edition usually sits where ServiceNow and Jira
//     Cloud cannot reach it. Polling needs only the outbound connection a
//     destination already uses.
//   - Their callbacks are configured by hand on the far side, a second
//     place for the setup to be wrong, and a callback missed while this
//     server restarts is gone -- a poll would still be needed to catch up.
//   - The cost is small: one ServiceNow query per destination per pass, one
//     Jira read per open issue, every few minutes, bounded per pass. A
//     resolve arriving minutes late changes nothing about an incident that
//     has already been worked elsewhere.
//
// # What a ticket carries
//
// The incident's summary and masked evidence only: detector names and
// counts, never a matched value, never a file name or its contents. The
// user is as the tenant's pseudonym setting shows it to the caller (see
// internal/server/automation). The credential is the destination's sealed
// secret, opened for the call and never logged.

// Kinds of ticketing destination.
const (
	KindWebhook    = "webhook"
	KindServiceNow = "servicenow"
	KindJiraCloud  = "jira_cloud"
	KindJiraDC     = "jira_dc"
)

// Native reports whether a kind is a vendor client, which returns a key.
func Native(kind string) bool {
	return kind == KindServiceNow || kind == KindJiraCloud || kind == KindJiraDC ||
		kind == KindFreshservice || kind == KindZendesk
}

// ValidKind reports whether the schema accepts a kind.
func ValidKind(kind string) bool { return kind == KindWebhook || Native(kind) }

// Ref is the record a native destination made.
type Ref struct {
	// Key is what a person reads and searches for: INC0010023, SEC-42.
	Key string
	// ID is the vendor's own identifier: a ServiceNow sys_id, a Jira issue
	// id. Status reads go by ID where the vendor allows.
	ID string
	// URL opens the record in the vendor's UI.
	URL string
	// Status is the vendor's own word for the record's state.
	Status string
}

// State is a record's state as the status poll read it.
type State struct {
	Status   string
	Resolved bool
	// Resolution is the vendor's close code or resolution, for the note.
	Resolution string
	// Missing is a record the far side no longer has (deleted, or out of
	// the credential's reach).
	Missing bool
}

// ServiceNowConfig is a ServiceNow destination's non-secret settings. The
// URL is the instance (https://acme.service-now.com); the secret is the
// password (basic) or the OAuth client secret (oauth, client credentials).
type ServiceNowConfig struct {
	Auth     string `json:"auth"` // basic | oauth
	Username string `json:"username,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	// AssignmentGroup is the group's sys_id; empty leaves ServiceNow's own
	// assignment rules to choose.
	AssignmentGroup string `json:"assignment_group,omitempty"`
	// Category is a choice value on the incident table ("inquiry",
	// "software"); empty leaves the default.
	Category string `json:"category,omitempty"`
}

// JiraConfig is a Jira destination's non-secret settings. The URL is the
// site (https://acme.atlassian.net) or the Data Center base URL; the secret
// is the API token (Cloud, with Email) or the personal access token (Data
// Center).
type JiraConfig struct {
	ProjectKey string `json:"project_key"`
	IssueType  string `json:"issue_type,omitempty"`
	Email      string `json:"email,omitempty"`
}

var (
	sysIDRe      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	projectKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,19}$`)
	issueTypeRe  = regexp.MustCompile(`^[\p{L}\p{N} _\-]{1,60}$`)
	plainRe      = regexp.MustCompile(`^[\p{L}\p{N} _.@\-]{1,100}$`)
	emailRe      = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

// ParseConfig checks a kind's settings and returns them normalised, for
// storing. A webhook has none.
func ParseConfig(kind string, raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	switch kind {
	case KindWebhook:
		return json.RawMessage(`{}`), nil
	case KindServiceNow:
		c, err := serviceNowConfig(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(c)
	case KindJiraCloud, KindJiraDC:
		c, err := jiraConfig(kind, raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(c)
	case KindFreshservice:
		c, err := freshserviceConfig(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(c)
	case KindZendesk:
		c, err := zendeskConfig(raw)
		if err != nil {
			return nil, err
		}
		return json.Marshal(c)
	}
	return nil, fmt.Errorf("kind must be one of webhook, servicenow, jira_cloud, jira_dc, freshservice, zendesk")
}

func serviceNowConfig(raw json.RawMessage) (ServiceNowConfig, error) {
	var c ServiceNowConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, errors.New("ServiceNow settings are not valid JSON")
	}
	c.Auth = strings.TrimSpace(c.Auth)
	c.Username, c.ClientID = strings.TrimSpace(c.Username), strings.TrimSpace(c.ClientID)
	c.AssignmentGroup, c.Category = strings.TrimSpace(c.AssignmentGroup), strings.TrimSpace(c.Category)
	if c.Auth == "" {
		c.Auth = "basic"
	}
	switch c.Auth {
	case "basic":
		if !plainRe.MatchString(c.Username) {
			return c, errors.New("ServiceNow basic auth needs the integration user's user name")
		}
		c.ClientID = ""
	case "oauth":
		if !plainRe.MatchString(c.ClientID) {
			return c, errors.New("ServiceNow OAuth needs the application registry's client id")
		}
		c.Username = ""
	default:
		return c, errors.New("ServiceNow auth must be basic or oauth")
	}
	if c.AssignmentGroup != "" && !sysIDRe.MatchString(c.AssignmentGroup) {
		return c, errors.New("the ServiceNow assignment group is its sys_id: 32 lowercase hex digits")
	}
	if c.Category != "" && !plainRe.MatchString(c.Category) {
		return c, errors.New("the ServiceNow category is a choice value such as inquiry or software")
	}
	return c, nil
}

func jiraConfig(kind string, raw json.RawMessage) (JiraConfig, error) {
	var c JiraConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, errors.New("Jira settings are not valid JSON")
	}
	c.ProjectKey = strings.ToUpper(strings.TrimSpace(c.ProjectKey))
	c.IssueType, c.Email = strings.TrimSpace(c.IssueType), strings.TrimSpace(c.Email)
	if c.IssueType == "" {
		c.IssueType = "Task"
	}
	if !projectKeyRe.MatchString(c.ProjectKey) {
		return c, errors.New("the Jira project key is 2-20 capitals and digits, like SEC")
	}
	if !issueTypeRe.MatchString(c.IssueType) {
		return c, errors.New("the Jira issue type is a name such as Task or Bug")
	}
	if kind == KindJiraCloud {
		if !emailRe.MatchString(c.Email) {
			return c, errors.New("Jira Cloud needs the email address the API token belongs to")
		}
	} else {
		c.Email = ""
	}
	return c, nil
}

// Open creates the record for a ticket. A webhook destination delivers the
// signed notice and returns an empty Ref: it has no record to name.
func Open(ctx context.Context, dest Destination, t Ticket) (Ref, error) {
	switch dest.Kind {
	case "", KindWebhook:
		return Ref{}, CreateTicket(ctx, dest, t)
	case KindServiceNow:
		return serviceNowOpen(ctx, dest, t)
	case KindJiraCloud, KindJiraDC:
		return jiraOpen(ctx, dest, t)
	case KindFreshservice:
		return freshserviceOpen(ctx, dest, t)
	case KindZendesk:
		return zendeskOpen(ctx, dest, t)
	}
	return Ref{}, fmt.Errorf("ticketing: unknown destination kind %q", dest.Kind)
}

// Status reads the state of records a native destination made, keyed by
// Ref.ID. A record absent from the answer was not read (a transient
// failure for that one record); a record the far side no longer has comes
// back Missing. The error is for the destination as a whole -- bad
// credentials, unreachable -- and leaves every record unread.
func Status(ctx context.Context, dest Destination, refs []Ref) (map[string]State, error) {
	if len(refs) == 0 {
		return map[string]State{}, nil
	}
	switch dest.Kind {
	case KindServiceNow:
		return serviceNowStatus(ctx, dest, refs)
	case KindJiraCloud, KindJiraDC:
		return jiraStatus(ctx, dest, refs)
	case KindFreshservice:
		return freshserviceStatusRead(ctx, dest, refs)
	case KindZendesk:
		return zendeskStatusRead(ctx, dest, refs)
	}
	return nil, fmt.Errorf("ticketing: %q destinations have no status to read", dest.Kind)
}

// Title is the record's one-line summary.
func Title(t Ticket) string {
	s := fmt.Sprintf("DSS ONE: %s severity incident", strings.ToUpper(t.Severity))
	if t.Channel != "" {
		s += " on " + t.Channel
	}
	if t.PolicyName != "" {
		s += " (" + t.PolicyName + ")"
	}
	s += fmt.Sprintf(", risk %d", t.RiskScore)
	if len(s) > 240 {
		s = s[:240]
	}
	return s
}

// Body is the record's description as plain lines: the incident's summary
// and its masked evidence. Nothing here is a file name, a file's contents
// or a matched value -- detector names and counts are as far as it goes.
func Body(t Ticket) []string {
	lines := []string{
		"DSS ONE opened an incident.",
		"",
		"Severity: " + strings.ToUpper(t.Severity),
		fmt.Sprintf("Risk score: %d / 100", t.RiskScore),
	}
	if t.Channel != "" {
		lines = append(lines, "Channel: "+t.Channel)
	}
	if t.Hostname != "" {
		lines = append(lines, "Device: "+t.Hostname)
	}
	if t.ActorUser != "" {
		lines = append(lines, "User: "+t.ActorUser)
	}
	if t.PolicyName != "" {
		lines = append(lines, "Policy: "+t.PolicyName)
	}
	lines = append(lines, fmt.Sprintf("Events: %d, first %s, last %s", t.EventCount,
		t.FirstSeen.UTC().Format("2006-01-02 15:04 MST"), t.LastSeen.UTC().Format("2006-01-02 15:04 MST")))
	if len(t.Detectors) > 0 {
		names := make([]string, 0, len(t.Detectors))
		for k := range t.Detectors {
			names = append(names, k)
		}
		sort.Strings(names)
		parts := make([]string, 0, len(names))
		for _, k := range names {
			parts = append(parts, fmt.Sprintf("%s x%d", k, t.Detectors[k]))
		}
		lines = append(lines, "Detected (counts only, no values): "+strings.Join(parts, ", "))
	}
	lines = append(lines, "", "Incident ID: "+t.IncidentID.String())
	if t.Link != "" {
		lines = append(lines, "Open in DSS ONE: "+t.Link)
	}
	lines = append(lines, "",
		"This ticket carries no file contents and no matched values. The evidence, where it was captured, is in DSS ONE behind its own access grant.")
	return lines
}

// --- HTTP plumbing shared by the native clients --------------------------------

// client is a guarded HTTP client: the reach policy at connect time, no
// redirects, the same rules as the webhook delivery above.
func client(reach siem.Reach) *http.Client {
	return &http.Client{
		Timeout: writeTimeout,
		Transport: breaker.Default.Transport("ticketing", &http.Transport{
			DialContext:       reach.DialContext(dialTimeout),
			ForceAttemptHTTP2: true,
		}),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// baseURL checks a destination's URL and returns it without a trailing
// slash, query or fragment.
func baseURL(dest Destination) (string, error) {
	u, err := url.Parse(strings.TrimSpace(dest.URL))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("ticketing: %q is not a URL", dest.URL)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && dest.Reach == siem.ReachPrivate) {
		return "", fmt.Errorf("ticketing: %s must be https", dest.Kind)
	}
	if u.User != nil {
		return "", fmt.Errorf("ticketing: the URL must not carry credentials")
	}
	u.Path, u.RawQuery, u.Fragment = strings.TrimRight(u.Path, "/"), "", ""
	return u.String(), nil
}

// call sends one JSON request and decodes a JSON answer into out (nil to
// ignore it). The error names the vendor's own reason when there is one,
// and never the credential.
// notReachedError is a request that never got an answer: the connection
// was refused, timed out, or -- most often on a test -- DSS ONE's own
// address guard (siem.Reach) declined to connect. Its text is the transport
// error, unchanged; Reason words it for a person, so a caller does not say
// the vendor "refused" something it never saw.
type notReachedError struct{ err error }

func (e *notReachedError) Error() string { return e.err.Error() }
func (e *notReachedError) Unwrap() error { return e.err }

// Reason is why no answer came, as a sentence fragment.
func (e *notReachedError) Reason() string {
	var op *net.OpError
	if errors.As(e.err, &op) && op.Err != nil {
		if msg := op.Err.Error(); strings.HasPrefix(msg, "siem: ") {
			return "DSS ONE's own address rules stopped the connection (" +
				strings.TrimPrefix(msg, "siem: ") + "); nothing was sent"
		}
		return "the connection failed: " + op.Err.Error()
	}
	return "the connection failed: " + e.err.Error()
}

// reachedOr words a failed call: "could not reach X: <reason>" when no
// answer came, else the vendor's refusal as refused says it.
func reachedOr(err error, vendor, refused string) error {
	var nr *notReachedError
	if errors.As(err, &nr) {
		return fmt.Errorf("ticketing: could not reach %s: %s", vendor, nr.Reason())
	}
	return fmt.Errorf("ticketing: %s: %w", refused, err)
}

func call(ctx context.Context, c *http.Client, method, u string, header http.Header, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", siem.Vendor+"-"+siem.Product)
	resp, err := c.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return 0, &notReachedError{err: err}
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s%s", resp.Status, vendorReason(reply))
	}
	if out != nil && len(reply) > 0 {
		if err := json.Unmarshal(reply, out); err != nil {
			return resp.StatusCode, fmt.Errorf("unreadable answer: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// vendorReason pulls the human part out of ServiceNow's {"error":
// {"message","detail"}} and Jira's {"errorMessages":[], "errors":{}}.
func vendorReason(reply []byte) string {
	var r struct {
		Error struct {
			Message string `json:"message"`
			Detail  string `json:"detail"`
		} `json:"error"`
		ErrorMessages []string          `json:"errorMessages"`
		Errors        map[string]string `json:"errors"`
		Message       string            `json:"message"`
	}
	if json.Unmarshal(reply, &r) != nil {
		return ""
	}
	var parts []string
	if r.Error.Message != "" {
		parts = append(parts, r.Error.Message)
	}
	if r.Error.Detail != "" {
		parts = append(parts, r.Error.Detail)
	}
	parts = append(parts, r.ErrorMessages...)
	keys := make([]string, 0, len(r.Errors))
	for k := range r.Errors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+": "+r.Errors[k])
	}
	if r.Message != "" && len(parts) == 0 {
		parts = append(parts, r.Message)
	}
	if len(parts) == 0 {
		return ""
	}
	s := ": " + strings.Join(parts, "; ")
	if len(s) > 400 {
		s = s[:400] + "…"
	}
	return s
}

// tokenCache keeps OAuth tokens between calls, keyed by a hash of the
// credential so a rotated secret gets a fresh token.
type cachedToken struct {
	token string
	until time.Time
}
