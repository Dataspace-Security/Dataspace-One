package ticketing

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Jira, Cloud and Data Center.
//
// Create: POST /rest/api/{3|2}/issue in the configured project and issue
// type, labelled "dssone" and "dssone-<severity>" so a board can filter on
// them. Cloud's v3 API wants the description as Atlassian Document Format;
// Data Center's v2 takes plain text.
// State: GET /rest/api/{3|2}/issue/{key}?fields=status,resolution, one per
// open issue. One read per issue rather than a JQL search because a JQL
// `key in (...)` naming one deleted issue fails the whole query; a status
// category of "done" counts as resolved.
//
// Auth is an API token with the account's email (Cloud, HTTP basic) or a
// personal access token (Data Center, bearer). The account needs create
// and browse on the project.

func jiraAPI(kind string) string {
	if kind == KindJiraCloud {
		return "/rest/api/3"
	}
	return "/rest/api/2"
}

func jiraAuth(dest Destination, cfg JiraConfig) (http.Header, error) {
	if len(dest.Secret) == 0 {
		return nil, errors.New("ticketing: this Jira destination has no token")
	}
	h := http.Header{}
	if dest.Kind == KindJiraCloud {
		h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.Email+":"+string(dest.Secret))))
	} else {
		h.Set("Authorization", "Bearer "+string(dest.Secret))
	}
	return h, nil
}

// adf wraps plain lines as an Atlassian Document Format document: one
// paragraph per non-empty run of lines.
func adf(lines []string) map[string]any {
	var content []any
	var para []any
	flush := func() {
		if len(para) > 0 {
			content = append(content, map[string]any{"type": "paragraph", "content": para})
			para = nil
		}
	}
	for _, l := range lines {
		if l == "" {
			flush()
			continue
		}
		if len(para) > 0 {
			para = append(para, map[string]any{"type": "hardBreak"})
		}
		para = append(para, map[string]any{"type": "text", "text": l})
	}
	flush()
	return map[string]any{"type": "doc", "version": 1, "content": content}
}

func jiraOpen(ctx context.Context, dest Destination, t Ticket) (Ref, error) {
	base, err := baseURL(dest)
	if err != nil {
		return Ref{}, err
	}
	cfg, err := jiraConfig(dest.Kind, dest.Config)
	if err != nil {
		return Ref{}, fmt.Errorf("ticketing: %w", err)
	}
	h, err := jiraAuth(dest, cfg)
	if err != nil {
		return Ref{}, err
	}
	c := client(dest.Reach)
	defer c.CloseIdleConnections()

	var description any = strings.Join(Body(t), "\n")
	if dest.Kind == KindJiraCloud {
		description = adf(Body(t))
	}
	severity := strings.ToLower(strings.TrimSpace(t.Severity))
	if severity == "" {
		severity = "medium"
	}
	body := map[string]any{"fields": map[string]any{
		"project":     map[string]string{"key": cfg.ProjectKey},
		"issuetype":   map[string]string{"name": cfg.IssueType},
		"summary":     Title(t),
		"description": description,
		"labels":      []string{"dssone", "dssone-" + severity},
	}}
	var out struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if _, err := call(ctx, c, http.MethodPost, base+jiraAPI(dest.Kind)+"/issue", h, body, &out); err != nil {
		return Ref{}, fmt.Errorf("ticketing: Jira refused the issue: %w", err)
	}
	if out.Key == "" {
		return Ref{}, errors.New("ticketing: Jira answered without an issue key")
	}
	return Ref{Key: out.Key, ID: out.Key, URL: base + "/browse/" + url.PathEscape(out.Key)}, nil
}

func jiraStatus(ctx context.Context, dest Destination, refs []Ref) (map[string]State, error) {
	base, err := baseURL(dest)
	if err != nil {
		return nil, err
	}
	cfg, err := jiraConfig(dest.Kind, dest.Config)
	if err != nil {
		return nil, fmt.Errorf("ticketing: %w", err)
	}
	h, err := jiraAuth(dest, cfg)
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
		var out struct {
			Fields struct {
				Status struct {
					Name           string `json:"name"`
					StatusCategory struct {
						Key string `json:"key"`
					} `json:"statusCategory"`
				} `json:"status"`
				Resolution *struct {
					Name string `json:"name"`
				} `json:"resolution"`
			} `json:"fields"`
		}
		code, err := call(ctx, c, http.MethodGet,
			base+jiraAPI(dest.Kind)+"/issue/"+url.PathEscape(r.ID)+"?fields=status,resolution", h, nil, &out)
		switch {
		case code == http.StatusNotFound:
			states[r.ID] = State{Status: "Not found in Jira", Missing: true}
			continue
		case code == http.StatusUnauthorized || code == http.StatusForbidden:
			// The credential, not the issue: stop and say so once.
			return nil, fmt.Errorf("ticketing: Jira refused the status read: %w", err)
		case err != nil:
			lastErr = err
			continue
		}
		st := State{Status: out.Fields.Status.Name, Resolved: out.Fields.Status.StatusCategory.Key == "done"}
		if out.Fields.Resolution != nil {
			st.Resolution = out.Fields.Resolution.Name
		}
		states[r.ID] = st
	}
	if len(states) == 0 && lastErr != nil {
		return nil, fmt.Errorf("ticketing: Jira status read failed: %w", lastErr)
	}
	return states, nil
}
