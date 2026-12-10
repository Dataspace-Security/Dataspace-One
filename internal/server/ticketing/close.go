package ticketing

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Close resolves, on the far side, the record a native destination made
// for an incident that was resolved here (GC8, close on resolve). note is
// what is written there with it. It returns the record's new status in the
// vendor's words.
//
// Jira: the issue's available transitions are read and the first whose
// target status is in the "done" category is taken; the note is added as a
// comment first, so the reason travels even if the workflow has no done
// transition (then the error says so). ServiceNow: the incident record is
// set to state 6 (Resolved) with the note as close_notes.
func Close(ctx context.Context, dest Destination, ref Ref, note string) (string, error) {
	switch dest.Kind {
	case KindServiceNow:
		return serviceNowClose(ctx, dest, ref, note)
	case KindJiraCloud, KindJiraDC:
		return jiraClose(ctx, dest, ref, note)
	case KindFreshservice:
		return freshserviceClose(ctx, dest, ref, note)
	case KindZendesk:
		return zendeskClose(ctx, dest, ref, note)
	}
	return "", fmt.Errorf("ticketing: %q destinations have no record to close", dest.Kind)
}

func jiraClose(ctx context.Context, dest Destination, ref Ref, note string) (string, error) {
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
	issue := base + jiraAPI(dest.Kind) + "/issue/" + url.PathEscape(ref.ID)

	var comment any = note
	if dest.Kind == KindJiraCloud {
		comment = adf([]string{note})
	}
	if _, err := call(ctx, c, http.MethodPost, issue+"/comment", h, map[string]any{"body": comment}, nil); err != nil {
		return "", fmt.Errorf("ticketing: Jira refused the comment: %w", err)
	}

	var tr struct {
		Transitions []struct {
			ID string `json:"id"`
			To struct {
				Name           string `json:"name"`
				StatusCategory struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"to"`
		} `json:"transitions"`
	}
	if _, err := call(ctx, c, http.MethodGet, issue+"/transitions", h, nil, &tr); err != nil {
		return "", fmt.Errorf("ticketing: Jira transitions read failed: %w", err)
	}
	for _, t := range tr.Transitions {
		if strings.EqualFold(t.To.StatusCategory.Key, "done") {
			if _, err := call(ctx, c, http.MethodPost, issue+"/transitions", h,
				map[string]any{"transition": map[string]string{"id": t.ID}}, nil); err != nil {
				return "", fmt.Errorf("ticketing: Jira refused the transition to %s: %w", t.To.Name, err)
			}
			return t.To.Name, nil
		}
	}
	return "", errors.New("ticketing: the issue's workflow offers no transition to a done status from where it is")
}

func serviceNowClose(ctx context.Context, dest Destination, ref Ref, note string) (string, error) {
	base, err := baseURL(dest)
	if err != nil {
		return "", err
	}
	cfg, err := serviceNowConfig(dest.Config)
	if err != nil {
		return "", fmt.Errorf("ticketing: %w", err)
	}
	if !sysIDRe.MatchString(ref.ID) {
		return "", errors.New("ticketing: the record has no ServiceNow id")
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()
	h, err := serviceNowAuth(ctx, c, base, dest, cfg)
	if err != nil {
		return "", err
	}
	var out struct {
		Result map[string]any `json:"result"`
	}
	if _, err := call(ctx, c, http.MethodPatch,
		base+"/api/now/table/incident/"+ref.ID+"?sysparm_fields=state&sysparm_display_value=all", h,
		map[string]string{"state": "6", "close_notes": note}, &out); err != nil {
		return "", fmt.Errorf("ticketing: ServiceNow refused to resolve the record: %w", err)
	}
	return "Resolved", nil
}
