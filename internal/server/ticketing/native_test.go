package ticketing

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/google/uuid"
)

// Fakes of the two vendors' REST APIs, shaped after their documented
// requests and answers. They record what they were sent so a test can
// assert on the wire, and on what never reaches it.

type fakeVendor struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	requests []fakeRequest
	// state is a record's state by id: ServiceNow sys_id or Jira key.
	state map[string][2]string // {state value or status name, category or display}
	gone  map[string]bool
	// refuse answers every request with this status when set.
	refuse int
}

type fakeRequest struct {
	method, path, query, auth string
	body                      map[string]any
}

const sysID = "0123456789abcdef0123456789abcdef"

func newFakeVendor(t *testing.T) *fakeVendor {
	f := &fakeVendor{t: t, state: map[string][2]string{}, gone: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeVendor) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	req := fakeRequest{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, auth: r.Header.Get("Authorization")}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		_ = json.Unmarshal(raw, &req.body)
	} else if len(raw) > 0 {
		req.body = map[string]any{"form": string(raw)}
	}
	f.requests = append(f.requests, req)
	if f.refuse != 0 {
		w.WriteHeader(f.refuse)
		_, _ = io.WriteString(w, `{"error":{"message":"User Not Authenticated","detail":"Required to provide Auth information"},"errorMessages":["You do not have permission"]}`)
		return
	}

	switch {
	case r.URL.Path == "/oauth_token.do":
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "sn-oauth-token", "expires_in": 1799})
	case r.Method == http.MethodPost && r.URL.Path == "/api/now/table/incident":
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{
			"sys_id": map[string]string{"value": sysID, "display_value": sysID},
			"number": map[string]string{"value": "INC0010023", "display_value": "INC0010023"},
			"state":  map[string]string{"value": "1", "display_value": "New"},
		}})
	case r.Method == http.MethodGet && r.URL.Path == "/api/now/table/incident":
		var rows []any
		for id, st := range f.state {
			if strings.Contains(r.URL.Query().Get("sysparm_query"), id) {
				rows = append(rows, map[string]any{
					"sys_id":     map[string]string{"value": id, "display_value": id},
					"state":      map[string]string{"value": st[0], "display_value": st[1]},
					"close_code": map[string]string{"value": "Solved (Permanently)", "display_value": "Solved (Permanently)"},
				})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": rows})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issue"):
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "10042", "key": "SEC-42", "self": f.srv.URL + "/rest/api/3/issue/10042"})
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/project/"):
		key := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if key != "SEC" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"errorMessages":["No project could be found with key '`+key+`'."]}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "10000", "key": key, "name": "Security Operations"})
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/issue/"):
		key := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if f.gone[key] {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"errorMessages":["Issue does not exist or you do not have permission to see it."]}`)
			return
		}
		st := f.state[key]
		_ = json.NewEncoder(w).Encode(map[string]any{"key": key, "fields": map[string]any{
			"status":     map[string]any{"name": st[0], "statusCategory": map[string]string{"key": st[1]}},
			"resolution": map[string]string{"name": "Done"},
		}})
	default:
		http.NotFound(w, r)
	}
}

func sampleTicket() Ticket {
	return Ticket{
		TenantSlug: "alpha", IncidentID: uuid.MustParse("11111111-1111-1111-1111-111111111111"),
		Severity: "high", Status: "new", RiskScore: 85, Channel: "usb", ActorUser: "User 7F3A2C",
		EventCount: 3, FirstSeen: time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC), LastSeen: time.Date(2026, 11, 24, 10, 5, 0, 0, time.UTC),
		Hostname: "fin-laptop-07", PolicyName: "Aadhaar to removable media",
		Detectors: map[string]int{"aadhaar": 12, "pan": 3}, Link: "https://console.example/incidents?id=1111",
	}
}

func (f *fakeVendor) dest(kind string, cfg any, secret string) Destination {
	raw, _ := json.Marshal(cfg)
	return Destination{Name: kind, Kind: kind, URL: f.srv.URL + "/", Secret: []byte(secret), Reach: siem.ReachPrivate, Config: raw}
}

func TestServiceNowCreatesAnIncidentAndReadsItBack(t *testing.T) {
	f := newFakeVendor(t)
	dest := f.dest(KindServiceNow, ServiceNowConfig{Auth: "basic", Username: "dssone.integration", AssignmentGroup: sysID}, "pw-not-logged")

	ref, err := Open(context.Background(), dest, sampleTicket())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if ref.Key != "INC0010023" || ref.ID != sysID || ref.Status != "New" {
		t.Errorf("ref = %+v", ref)
	}
	if !strings.Contains(ref.URL, "/nav_to.do?uri=incident.do%3Fsys_id%3D"+sysID) {
		t.Errorf("url = %s", ref.URL)
	}
	create := f.requests[0]
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("dssone.integration:pw-not-logged"))
	if create.auth != wantAuth {
		t.Errorf("auth = %q", create.auth)
	}
	if create.body["correlation_id"] != "11111111-1111-1111-1111-111111111111" ||
		create.body["urgency"] != "2" || create.body["assignment_group"] != sysID {
		t.Errorf("body = %v", create.body)
	}
	desc, _ := create.body["description"].(string)
	for _, want := range []string{"aadhaar x12", "User 7F3A2C", "fin-laptop-07", "no file contents"} {
		if !strings.Contains(desc, want) {
			t.Errorf("description lacks %q:\n%s", want, desc)
		}
	}

	f.state[sysID] = [2]string{"6", "Resolved"}
	states, err := Status(context.Background(), dest, []Ref{ref, {Key: "INC0000001", ID: strings.Repeat("a", 32)}})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st := states[sysID]; !st.Resolved || st.Status != "Resolved" || st.Resolution != "Solved (Permanently)" {
		t.Errorf("state = %+v", st)
	}
	if st := states[strings.Repeat("a", 32)]; !st.Missing {
		t.Errorf("a record the query did not return = %+v, want missing", st)
	}
}

func TestServiceNowOAuthUsesAClientCredentialToken(t *testing.T) {
	f := newFakeVendor(t)
	dest := f.dest(KindServiceNow, ServiceNowConfig{Auth: "oauth", ClientID: "dssone-client"}, "client-secret")
	if _, err := Open(context.Background(), dest, sampleTicket()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	if f.requests[0].path != "/oauth_token.do" || !strings.Contains(f.requests[0].body["form"].(string), "grant_type=client_credentials") {
		t.Errorf("first request = %+v", f.requests[0])
	}
	if f.requests[1].auth != "Bearer sn-oauth-token" {
		t.Errorf("create auth = %q", f.requests[1].auth)
	}
}

func TestJiraCloudCreatesAnIssueAndReadsItBack(t *testing.T) {
	f := newFakeVendor(t)
	dest := f.dest(KindJiraCloud, JiraConfig{ProjectKey: "SEC", Email: "dlp-bot@bank.example"}, "atlassian-token")

	ref, err := Open(context.Background(), dest, sampleTicket())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if ref.Key != "SEC-42" || ref.URL != f.srv.URL+"/browse/SEC-42" {
		t.Errorf("ref = %+v", ref)
	}
	create := f.requests[0]
	if create.path != "/rest/api/3/issue" {
		t.Errorf("path = %s", create.path)
	}
	if create.auth != "Basic "+base64.StdEncoding.EncodeToString([]byte("dlp-bot@bank.example:atlassian-token")) {
		t.Errorf("auth = %q", create.auth)
	}
	fields := create.body["fields"].(map[string]any)
	if fields["issuetype"].(map[string]any)["name"] != "Task" || fields["project"].(map[string]any)["key"] != "SEC" {
		t.Errorf("fields = %v", fields)
	}
	if doc, ok := fields["description"].(map[string]any); !ok || doc["type"] != "doc" {
		t.Errorf("Cloud description is not ADF: %v", fields["description"])
	}

	f.state["SEC-42"] = [2]string{"In Progress", "indeterminate"}
	states, err := Status(context.Background(), dest, []Ref{ref})
	if err != nil || states["SEC-42"].Resolved || states["SEC-42"].Status != "In Progress" {
		t.Fatalf("open issue: %+v, %v", states, err)
	}
	f.state["SEC-42"] = [2]string{"Done", "done"}
	f.gone["SEC-7"] = true
	states, err = Status(context.Background(), dest, []Ref{ref, {Key: "SEC-7", ID: "SEC-7"}})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !states["SEC-42"].Resolved || states["SEC-42"].Resolution != "Done" {
		t.Errorf("done issue = %+v", states["SEC-42"])
	}
	if !states["SEC-7"].Missing {
		t.Errorf("deleted issue = %+v", states["SEC-7"])
	}
}

func TestJiraDataCenterUsesAPersonalAccessTokenAndPlainText(t *testing.T) {
	f := newFakeVendor(t)
	dest := f.dest(KindJiraDC, JiraConfig{ProjectKey: "SEC", IssueType: "Bug"}, "dc-pat")
	if _, err := Open(context.Background(), dest, sampleTicket()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	create := f.requests[0]
	if create.path != "/rest/api/2/issue" || create.auth != "Bearer dc-pat" {
		t.Errorf("request = %s %q", create.path, create.auth)
	}
	if _, ok := create.body["fields"].(map[string]any)["description"].(string); !ok {
		t.Error("Data Center description is not plain text")
	}
}

func TestVendorRefusalsAreReportedWithoutTheCredential(t *testing.T) {
	f := newFakeVendor(t)
	f.refuse = http.StatusUnauthorized
	for _, dest := range []Destination{
		f.dest(KindServiceNow, ServiceNowConfig{Auth: "basic", Username: "u"}, "sekrit-pw"),
		f.dest(KindJiraCloud, JiraConfig{ProjectKey: "SEC", Email: "a@b.example"}, "sekrit-pw"),
	} {
		_, err := Open(context.Background(), dest, sampleTicket())
		if err == nil || !strings.Contains(err.Error(), "401") {
			t.Errorf("%s: err = %v", dest.Kind, err)
		}
		if strings.Contains(err.Error(), "sekrit") {
			t.Errorf("%s: the error carries the credential: %v", dest.Kind, err)
		}
		if _, err := Status(context.Background(), dest, []Ref{{Key: "SEC-1", ID: "SEC-1"}, {ID: sysID}}); err == nil {
			t.Errorf("%s: a refused status read passed", dest.Kind)
		}
	}
}

func TestTicketBodyCarriesNoFileContentOrPath(t *testing.T) {
	tk := sampleTicket()
	body := strings.Join(Body(tk), "\n") + Title(tk)
	for _, banned := range []string{`C:\`, "/home/", "evidence:"} {
		if strings.Contains(body, banned) {
			t.Errorf("ticket text carries %q", banned)
		}
	}
}

func TestParseConfig(t *testing.T) {
	for _, tc := range []struct {
		kind string
		cfg  string
		ok   bool
	}{
		{KindWebhook, `{"anything": 1}`, true},
		{KindServiceNow, `{"auth":"basic","username":"svc.dlp"}`, true},
		{KindServiceNow, `{"auth":"oauth","client_id":"abc123"}`, true},
		{KindServiceNow, `{"auth":"basic"}`, false},
		{KindServiceNow, `{"auth":"basic","username":"u","assignment_group":"Security Team"}`, false},
		{KindServiceNow, `{"auth":"kerberos","username":"u"}`, false},
		{KindJiraCloud, `{"project_key":"sec","email":"bot@bank.example"}`, true},
		{KindJiraCloud, `{"project_key":"SEC"}`, false},
		{KindJiraDC, `{"project_key":"SEC"}`, true},
		{KindJiraDC, `{"project_key":"S"}`, false},
		{"zendesk", `{}`, false},
	} {
		out, err := ParseConfig(tc.kind, json.RawMessage(tc.cfg))
		if (err == nil) != tc.ok {
			t.Errorf("%s %s: err = %v", tc.kind, tc.cfg, err)
		}
		if tc.kind == KindJiraCloud && tc.ok && !strings.Contains(string(out), `"SEC"`) {
			t.Errorf("project key not upper-cased: %s", out)
		}
	}
}
