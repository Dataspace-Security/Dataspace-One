package ticketing

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Test makes one harmless authenticated read against a native destination
// and says, in a sentence, what it proved: the address answers, the
// credential is accepted, and the account can see what records will be made
// in. Nothing is created, changed or left behind on the far side.
//
//   - ServiceNow: GET /api/now/table/incident?sysparm_limit=1 -- the table
//     records are made in, read with the configured credential (basic or
//     OAuth client credentials, which also proves the token exchange).
//   - Jira: GET /rest/api/{3|2}/project/{key} -- the configured project, which
//     needs the same browse permission status sync does.
//
// A webhook destination has no read to make; delivering a test notice
// would open a ticket in whatever is behind it, so it is refused here.
func Test(ctx context.Context, dest Destination) (string, error) {
	switch dest.Kind {
	case KindServiceNow:
		return serviceNowTest(ctx, dest)
	case KindJiraCloud, KindJiraDC:
		return jiraTest(ctx, dest)
	case KindFreshservice:
		return freshserviceTest(ctx, dest)
	case KindZendesk:
		return zendeskTest(ctx, dest)
	}
	return "", errors.New("ticketing: only ServiceNow, Jira, Freshservice and Zendesk destinations can be tested; a webhook test would file a ticket")
}

func serviceNowTest(ctx context.Context, dest Destination) (string, error) {
	base, err := baseURL(dest)
	if err != nil {
		return "", err
	}
	cfg, err := serviceNowConfig(dest.Config)
	if err != nil {
		return "", fmt.Errorf("ticketing: %w", err)
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	h, err := serviceNowAuth(ctx, c, base, dest, cfg)
	if err != nil {
		return "", err
	}
	var out struct {
		Result []map[string]any `json:"result"`
	}
	if _, err := call(ctx, c, http.MethodGet,
		base+"/api/now/table/incident?sysparm_limit=1&sysparm_fields=sys_id", h, nil, &out); err != nil {
		return "", reachedOr(err, "ServiceNow", "ServiceNow refused a read of the incident table")
	}
	how := "user " + cfg.Username
	if cfg.Auth == "oauth" {
		how = "OAuth client " + cfg.ClientID
	}
	return fmt.Sprintf("Connected to ServiceNow as %s; the incident table is readable.", how), nil
}

func jiraTest(ctx context.Context, dest Destination) (string, error) {
	base, err := baseURL(dest)
	if err != nil {
		return "", err
	}
	cfg, err := jiraConfig(dest.Kind, dest.Config)
	if err != nil {
		return "", fmt.Errorf("ticketing: %w", err)
	}
	h, err := jiraAuth(dest, cfg)
	if err != nil {
		return "", err
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	var out struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}
	if _, err := call(ctx, c, http.MethodGet,
		base+jiraAPI(dest.Kind)+"/project/"+url.PathEscape(cfg.ProjectKey), h, nil, &out); err != nil {
		return "", reachedOr(err, "Jira", "Jira refused a read of project "+cfg.ProjectKey)
	}
	name := strings.TrimSpace(out.Name)
	if name == "" {
		name = cfg.ProjectKey
	}
	return fmt.Sprintf("Connected to Jira; project %s (%s) is visible to this account.", cfg.ProjectKey, name), nil
}
