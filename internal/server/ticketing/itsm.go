package ticketing

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Freshservice and Zendesk, spoken to directly, with the same behaviour as
// ServiceNow and Jira: a record opened for an incident (by an analyst, on
// open, or by a playbook), its key stored on the incident, its status read
// back by the poller so a ticket resolved there resolves or annotates the
// incident here (on_external_resolve), and closed there when the incident
// is resolved here (close on resolve).
//
// Freshservice (API v2): POST /api/v2/tickets with the requester's email,
// status 2 (Open), priority from the severity, and the description as HTML.
// State: GET /api/v2/tickets/{id}, one per open ticket; status 4 (Resolved)
// and 5 (Closed) count as resolved. Auth is the agent's API key as the
// basic-auth user name with "X" as the password, which is Freshservice's
// documented scheme.
//
// Zendesk (Support API v2): POST /api/v2/tickets.json as an internal-only
// first comment, type incident, tagged "dssone" and "dssone-<severity>".
// State: GET /api/v2/tickets/show_many.json?ids=..., every open ticket in one
// read; "solved" and "closed" count as resolved. Auth is an API token:
// basic auth as "<agent email>/token" with the token as the password.

// More native kinds.
const (
	KindFreshservice = "freshservice"
	KindZendesk      = "zendesk"
)

// FreshserviceConfig is a Freshservice destination's non-secret settings.
// The URL is the helpdesk (https://acme.freshservice.com); the secret is the
// agent's API key.
type FreshserviceConfig struct {
	// RequesterEmail is who the ticket is raised on behalf of. Freshservice
	// requires a requester; a shared security mailbox is the usual choice.
	RequesterEmail string `json:"requester_email"`
	// GroupID is the agent group's numeric id; 0 leaves Freshservice's own
	// assignment rules to choose.
	GroupID int64 `json:"group_id,omitempty"`
}

// ZendeskConfig is a Zendesk destination's non-secret settings. The URL is
// the account (https://acme.zendesk.com); the secret is an API token.
type ZendeskConfig struct {
	// Email is the agent the API token authenticates as.
	Email   string `json:"email"`
	GroupID int64  `json:"group_id,omitempty"`
}

func freshserviceConfig(raw json.RawMessage) (FreshserviceConfig, error) {
	var c FreshserviceConfig
	if err := json.Unmarshal(orEmpty(raw), &c); err != nil {
		return c, errors.New("Freshservice settings are not valid JSON")
	}
	c.RequesterEmail = strings.TrimSpace(c.RequesterEmail)
	if !emailRe.MatchString(c.RequesterEmail) {
		return c, errors.New("Freshservice needs a requester email: who the tickets are raised for, such as a security mailbox")
	}
	if c.GroupID < 0 {
		return c, errors.New("the Freshservice group id is a positive number")
	}
	return c, nil
}

func zendeskConfig(raw json.RawMessage) (ZendeskConfig, error) {
	var c ZendeskConfig
	if err := json.Unmarshal(orEmpty(raw), &c); err != nil {
		return c, errors.New("Zendesk settings are not valid JSON")
	}
	c.Email = strings.TrimSpace(c.Email)
	if !emailRe.MatchString(c.Email) {
		return c, errors.New("Zendesk needs the email address of the agent the API token belongs to")
	}
	if c.GroupID < 0 {
		return c, errors.New("the Zendesk group id is a positive number")
	}
	return c, nil
}

func orEmpty(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage(`{}`)
	}
	return raw
}

// --- Freshservice -------------------------------------------------------------

var numericIDRe = regexp.MustCompile(`^[0-9]{1,19}$`)

func freshserviceAuth(dest Destination) (http.Header, error) {
	if len(dest.Secret) == 0 {
		return nil, errors.New("ticketing: this Freshservice destination has no API key")
	}
	h := http.Header{}
	h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(string(dest.Secret)+":X")))
	return h, nil
}

// freshservicePriority maps a severity onto 1 (low) to 4 (urgent).
func freshservicePriority(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	}
	return 1
}

// freshserviceStatus names the built-in statuses.
func freshserviceStatus(n int) (string, bool) {
	switch n {
	case 2:
		return "Open", false
	case 3:
		return "Pending", false
	case 4:
		return "Resolved", true
	case 5:
		return "Closed", true
	}
	return "Status " + strconv.Itoa(n), false
}

// htmlLines is the ticket body as HTML paragraphs, escaped: Freshservice
// renders the description as HTML, and a path or user name is not markup.
func htmlLines(lines []string) string {
	var b strings.Builder
	for _, l := range lines {
		if l == "" {
			b.WriteString("<br>")
			continue
		}
		b.WriteString("<div>")
		b.WriteString(html.EscapeString(l))
		b.WriteString("</div>")
	}
	return b.String()
}

func freshserviceSetup(dest Destination) (string, FreshserviceConfig, http.Header, error) {
	base, err := baseURL(dest)
	if err != nil {
		return "", FreshserviceConfig{}, nil, err
	}
	cfg, err := freshserviceConfig(dest.Config)
	if err != nil {
		return "", cfg, nil, fmt.Errorf("ticketing: %w", err)
	}
	h, err := freshserviceAuth(dest)
	return base, cfg, h, err
}

func freshserviceOpen(ctx context.Context, dest Destination, t Ticket) (Ref, error) {
	base, cfg, h, err := freshserviceSetup(dest)
	if err != nil {
		return Ref{}, err
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	body := map[string]any{
		"subject":     Title(t),
		"description": htmlLines(Body(t)),
		"email":       cfg.RequesterEmail,
		"priority":    freshservicePriority(t.Severity),
		"status":      2,
		"tags":        []string{"dssone", "dssone-" + strings.ToLower(orDefault(t.Severity, "medium"))},
	}
	if cfg.GroupID > 0 {
		body["group_id"] = cfg.GroupID
	}
	var out struct {
		Ticket struct {
			ID     int64 `json:"id"`
			Status int   `json:"status"`
		} `json:"ticket"`
	}
	if _, err := call(ctx, c, http.MethodPost, base+"/api/v2/tickets", h, body, &out); err != nil {
		return Ref{}, reachedOr(err, "Freshservice", "Freshservice refused the ticket")
	}
	if out.Ticket.ID == 0 {
		return Ref{}, errors.New("ticketing: Freshservice answered without a ticket id")
	}
	id := strconv.FormatInt(out.Ticket.ID, 10)
	status, _ := freshserviceStatus(out.Ticket.Status)
	return Ref{Key: "#" + id, ID: id, URL: base + "/a/tickets/" + id, Status: status}, nil
}

func freshserviceStatusRead(ctx context.Context, dest Destination, refs []Ref) (map[string]State, error) {
	base, _, h, err := freshserviceSetup(dest)
	if err != nil {
		return nil, err
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	states := map[string]State{}
	var lastErr error
	for _, r := range refs {
		if ctx.Err() != nil {
			break
		}
		if !numericIDRe.MatchString(r.ID) {
			continue
		}
		var out struct {
			Ticket struct {
				Status int `json:"status"`
			} `json:"ticket"`
		}
		code, err := call(ctx, c, http.MethodGet, base+"/api/v2/tickets/"+r.ID, h, nil, &out)
		switch {
		case code == http.StatusNotFound:
			states[r.ID] = State{Status: "Not found in Freshservice", Missing: true}
			continue
		case code == http.StatusUnauthorized || code == http.StatusForbidden:
			return nil, fmt.Errorf("ticketing: Freshservice refused the status read: %w", err)
		case err != nil:
			lastErr = err
			continue
		}
		name, done := freshserviceStatus(out.Ticket.Status)
		states[r.ID] = State{Status: name, Resolved: done}
	}
	if len(states) == 0 && lastErr != nil {
		return nil, reachedOr(lastErr, "Freshservice", "Freshservice status read failed")
	}
	return states, nil
}

func freshserviceClose(ctx context.Context, dest Destination, ref Ref, note string) (string, error) {
	base, _, h, err := freshserviceSetup(dest)
	if err != nil {
		return "", err
	}
	if !numericIDRe.MatchString(ref.ID) {
		return "", errors.New("ticketing: the record has no Freshservice id")
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	// The note first, as a private note, so the reason travels even if the
	// status change is refused (a required field on resolve, say).
	if _, err := call(ctx, c, http.MethodPost, base+"/api/v2/tickets/"+ref.ID+"/notes", h,
		map[string]any{"body": htmlLines([]string{note}), "private": true}, nil); err != nil {
		return "", reachedOr(err, "Freshservice", "Freshservice refused the note")
	}
	if _, err := call(ctx, c, http.MethodPut, base+"/api/v2/tickets/"+ref.ID, h, map[string]any{"status": 4}, nil); err != nil {
		return "", reachedOr(err, "Freshservice", "Freshservice refused to resolve the ticket")
	}
	return "Resolved", nil
}

func freshserviceTest(ctx context.Context, dest Destination) (string, error) {
	base, cfg, h, err := freshserviceSetup(dest)
	if err != nil {
		return "", err
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	if _, err := call(ctx, c, http.MethodGet, base+"/api/v2/tickets?per_page=1", h, nil, nil); err != nil {
		return "", reachedOr(err, "Freshservice", "Freshservice refused a read of the ticket list")
	}
	return fmt.Sprintf("Connected to Freshservice; tickets are readable and will be raised for %s.", cfg.RequesterEmail), nil
}

// --- Zendesk ------------------------------------------------------------------

func zendeskSetup(dest Destination) (string, ZendeskConfig, http.Header, error) {
	base, err := baseURL(dest)
	if err != nil {
		return "", ZendeskConfig{}, nil, err
	}
	cfg, err := zendeskConfig(dest.Config)
	if err != nil {
		return "", cfg, nil, fmt.Errorf("ticketing: %w", err)
	}
	if len(dest.Secret) == 0 {
		return "", cfg, nil, errors.New("ticketing: this Zendesk destination has no API token")
	}
	h := http.Header{}
	h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.Email+"/token:"+string(dest.Secret))))
	return base, cfg, h, nil
}

func zendeskPriority(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "urgent"
	case "high":
		return "high"
	case "medium":
		return "normal"
	}
	return "low"
}

func zendeskStatusName(s string) string {
	if s == "" {
		return "unknown"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func zendeskOpen(ctx context.Context, dest Destination, t Ticket) (Ref, error) {
	base, cfg, h, err := zendeskSetup(dest)
	if err != nil {
		return Ref{}, err
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	tk := map[string]any{
		"subject":  Title(t),
		"comment":  map[string]any{"body": strings.Join(Body(t), "\n"), "public": false},
		"priority": zendeskPriority(t.Severity),
		"type":     "incident",
		"tags":     []string{"dssone", "dssone-" + strings.ToLower(orDefault(t.Severity, "medium"))},
	}
	if cfg.GroupID > 0 {
		tk["group_id"] = cfg.GroupID
	}
	var out struct {
		Ticket struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
		} `json:"ticket"`
	}
	if _, err := call(ctx, c, http.MethodPost, base+"/api/v2/tickets.json", h, map[string]any{"ticket": tk}, &out); err != nil {
		return Ref{}, reachedOr(err, "Zendesk", "Zendesk refused the ticket")
	}
	if out.Ticket.ID == 0 {
		return Ref{}, errors.New("ticketing: Zendesk answered without a ticket id")
	}
	id := strconv.FormatInt(out.Ticket.ID, 10)
	return Ref{Key: "#" + id, ID: id, URL: base + "/agent/tickets/" + id, Status: zendeskStatusName(out.Ticket.Status)}, nil
}

func zendeskStatusRead(ctx context.Context, dest Destination, refs []Ref) (map[string]State, error) {
	base, _, h, err := zendeskSetup(dest)
	if err != nil {
		return nil, err
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	var ids []string
	for _, r := range refs {
		if numericIDRe.MatchString(r.ID) {
			ids = append(ids, r.ID)
		}
	}
	states := map[string]State{}
	// show_many takes at most 100 ids a request.
	for start := 0; start < len(ids); start += 100 {
		end := min(start+100, len(ids))
		var out struct {
			Tickets []struct {
				ID     int64  `json:"id"`
				Status string `json:"status"`
			} `json:"tickets"`
		}
		if _, err := call(ctx, c, http.MethodGet,
			base+"/api/v2/tickets/show_many.json?ids="+strings.Join(ids[start:end], ","), h, nil, &out); err != nil {
			return nil, reachedOr(err, "Zendesk", "Zendesk status read failed")
		}
		for _, tk := range out.Tickets {
			s := strings.ToLower(tk.Status)
			states[strconv.FormatInt(tk.ID, 10)] = State{Status: zendeskStatusName(s), Resolved: s == "solved" || s == "closed"}
		}
		// show_many leaves out a ticket that no longer exists (deleted).
		for _, id := range ids[start:end] {
			if _, ok := states[id]; !ok {
				states[id] = State{Status: "Not found in Zendesk", Missing: true}
			}
		}
	}
	return states, nil
}

func zendeskClose(ctx context.Context, dest Destination, ref Ref, note string) (string, error) {
	base, _, h, err := zendeskSetup(dest)
	if err != nil {
		return "", err
	}
	if !numericIDRe.MatchString(ref.ID) {
		return "", errors.New("ticketing: the record has no Zendesk id")
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	if _, err := call(ctx, c, http.MethodPut, base+"/api/v2/tickets/"+ref.ID+".json", h,
		map[string]any{"ticket": map[string]any{"status": "solved", "comment": map[string]any{"body": note, "public": false}}}, nil); err != nil {
		return "", reachedOr(err, "Zendesk", "Zendesk refused to solve the ticket")
	}
	return "Solved", nil
}

func zendeskTest(ctx context.Context, dest Destination) (string, error) {
	base, cfg, h, err := zendeskSetup(dest)
	if err != nil {
		return "", err
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	var out struct {
		User struct {
			ID   *int64 `json:"id"`
			Role string `json:"role"`
		} `json:"user"`
	}
	if _, err := call(ctx, c, http.MethodGet, base+"/api/v2/users/me.json", h, nil, &out); err != nil {
		return "", reachedOr(err, "Zendesk", "Zendesk refused a read of the signed-in agent")
	}
	// A request Zendesk could not authenticate can still come back 200 as
	// the anonymous user; that is a failed sign-in, not a pass.
	if out.User.ID == nil || out.User.Role == "end-user" || out.User.Role == "" {
		return "", errors.New("ticketing: Zendesk did not accept the email and API token as an agent")
	}
	return fmt.Sprintf("Connected to Zendesk as %s (%s).", cfg.Email, out.User.Role), nil
}

func orDefault(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
