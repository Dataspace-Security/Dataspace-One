package ticketing

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ServiceNow, through the Table API on the incident table.
//
// Create: POST /api/now/table/incident. The record carries the DSS ONE
// incident id as correlation_id, so a ServiceNow administrator can find
// every record this product made, and urgency/impact from the severity.
// State: GET /api/now/table/incident?sysparm_query=sys_idIN... for every
// open record of a destination in one call. ServiceNow's incident states
// 6 (Resolved), 7 (Closed) and 8 (Canceled) count as resolved.
//
// Auth is basic (an integration user with the itil role, or a narrower
// custom role with create and read on incident) or OAuth client
// credentials (an application registry entry with the client-credentials
// grant enabled, run as such a user).

// serviceNowResolvedStates are the incident table's closed-out states.
var serviceNowResolvedStates = map[string]bool{"6": true, "7": true, "8": true}

// urgencyImpact maps a severity onto ServiceNow's 1 (high) to 3 (low).
func urgencyImpact(severity string) (string, string) {
	switch severity {
	case "critical":
		return "1", "1"
	case "high":
		return "2", "2"
	case "medium":
		return "2", "3"
	}
	return "3", "3"
}

func serviceNowAuth(ctx context.Context, c *http.Client, base string, dest Destination, cfg ServiceNowConfig) (http.Header, error) {
	if len(dest.Secret) == 0 {
		return nil, errors.New("ticketing: this ServiceNow destination has no credential")
	}
	h := http.Header{}
	if cfg.Auth == "oauth" {
		tok, err := serviceNowToken(ctx, c, base, cfg.ClientID, string(dest.Secret))
		if err != nil {
			return nil, err
		}
		h.Set("Authorization", "Bearer "+tok)
		return h, nil
	}
	h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.Username+":"+string(dest.Secret))))
	return h, nil
}

var (
	snTokensMu sync.Mutex
	snTokens   = map[string]cachedToken{}
)

// serviceNowToken is a client-credentials token from the instance's own
// OAuth endpoint, cached until a minute before it expires.
func serviceNowToken(ctx context.Context, c *http.Client, base, clientID, secret string) (string, error) {
	sum := sha256.Sum256([]byte(base + "\x00" + clientID + "\x00" + secret))
	key := hex.EncodeToString(sum[:])
	snTokensMu.Lock()
	if t, ok := snTokens[key]; ok && time.Now().Before(t.until) {
		snTokensMu.Unlock()
		return t.token, nil
	}
	snTokensMu.Unlock()

	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/oauth_token.do", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("ticketing: ServiceNow token request: %w", err)
	}
	defer resp.Body.Close()
	var r struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&r)
	if resp.StatusCode >= 300 || r.AccessToken == "" {
		reason := strings.TrimSpace(r.Error + " " + r.Description)
		if reason == "" {
			reason = resp.Status
		}
		return "", fmt.Errorf("ticketing: ServiceNow refused the OAuth client credential: %s", reason)
	}
	life := time.Duration(r.ExpiresIn) * time.Second
	if life <= 0 {
		life = 30 * time.Minute
	}
	snTokensMu.Lock()
	snTokens[key] = cachedToken{token: r.AccessToken, until: time.Now().Add(life - time.Minute)}
	snTokensMu.Unlock()
	return r.AccessToken, nil
}

func serviceNowOpen(ctx context.Context, dest Destination, t Ticket) (Ref, error) {
	base, err := baseURL(dest)
	if err != nil {
		return Ref{}, err
	}
	cfg, err := serviceNowConfig(dest.Config)
	if err != nil {
		return Ref{}, fmt.Errorf("ticketing: %w", err)
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	h, err := serviceNowAuth(ctx, c, base, dest, cfg)
	if err != nil {
		return Ref{}, err
	}

	urgency, impact := urgencyImpact(t.Severity)
	body := map[string]string{
		"short_description":   Title(t),
		"description":         strings.Join(Body(t), "\n"),
		"urgency":             urgency,
		"impact":              impact,
		"correlation_id":      t.IncidentID.String(),
		"correlation_display": "DSS ONE",
	}
	if cfg.AssignmentGroup != "" {
		body["assignment_group"] = cfg.AssignmentGroup
	}
	if cfg.Category != "" {
		body["category"] = cfg.Category
	}
	var out struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	if _, err := call(ctx, c, http.MethodPost,
		base+"/api/now/table/incident?sysparm_fields=sys_id,number,state&sysparm_display_value=all",
		h, body, &out); err != nil {
		return Ref{}, fmt.Errorf("ticketing: ServiceNow refused the incident: %w", err)
	}
	sysID, _ := snField(out.Result["sys_id"])
	number, _ := snField(out.Result["number"])
	stateValue, stateDisplay := snField(out.Result["state"])
	if !sysIDRe.MatchString(sysID) {
		return Ref{}, errors.New("ticketing: ServiceNow answered without a record")
	}
	return Ref{
		Key: firstNonEmpty(number, sysID), ID: sysID, Status: firstNonEmpty(stateDisplay, stateValue),
		URL: base + "/nav_to.do?uri=" + url.QueryEscape("incident.do?sys_id="+sysID),
	}, nil
}

func serviceNowStatus(ctx context.Context, dest Destination, refs []Ref) (map[string]State, error) {
	base, err := baseURL(dest)
	if err != nil {
		return nil, err
	}
	cfg, err := serviceNowConfig(dest.Config)
	if err != nil {
		return nil, fmt.Errorf("ticketing: %w", err)
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	h, err := serviceNowAuth(ctx, c, base, dest, cfg)
	if err != nil {
		return nil, err
	}

	ids := make([]string, 0, len(refs))
	for _, r := range refs {
		if sysIDRe.MatchString(r.ID) {
			ids = append(ids, r.ID)
		}
	}
	q := url.Values{
		"sysparm_query":         {"sys_idIN" + strings.Join(ids, ",")},
		"sysparm_fields":        {"sys_id,number,state,close_code"},
		"sysparm_display_value": {"all"},
		"sysparm_limit":         {fmt.Sprint(len(ids))},
	}
	var out struct {
		Result []map[string]json.RawMessage `json:"result"`
	}
	if _, err := call(ctx, c, http.MethodGet, base+"/api/now/table/incident?"+q.Encode(), h, nil, &out); err != nil {
		return nil, fmt.Errorf("ticketing: ServiceNow status read failed: %w", err)
	}
	states := map[string]State{}
	for _, row := range out.Result {
		id, _ := snField(row["sys_id"])
		value, display := snField(row["state"])
		_, closeCode := snField(row["close_code"])
		states[id] = State{Status: firstNonEmpty(display, value), Resolved: serviceNowResolvedStates[value], Resolution: closeCode}
	}
	// One query read every open record: one it did not return is gone.
	for _, id := range ids {
		if _, ok := states[id]; !ok {
			states[id] = State{Status: "Not found in ServiceNow", Missing: true}
		}
	}
	return states, nil
}

// snField reads a Table API field that is either a plain string or, with
// sysparm_display_value=all, {"value": ..., "display_value": ...}.
func snField(raw json.RawMessage) (value, display string) {
	if len(raw) == 0 {
		return "", ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s, s
	}
	var f struct {
		Value   string `json:"value"`
		Display string `json:"display_value"`
	}
	if json.Unmarshal(raw, &f) == nil {
		return f.Value, f.Display
	}
	return "", ""
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
