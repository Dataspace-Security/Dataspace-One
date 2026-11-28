package ticketing

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/siem"
)

// "Test connection" reads and never writes: one GET with the configured
// credential, and a sentence saying what it proved.
func TestConnectionTestIsOneAuthenticatedRead(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dest     func(f *fakeVendor) Destination
		wantPath string
		wantAuth string
		wantSay  string
	}{
		{
			name: "ServiceNow basic",
			dest: func(f *fakeVendor) Destination {
				return f.dest(KindServiceNow, ServiceNowConfig{Auth: "basic", Username: "dssone"}, "pw")
			},
			wantPath: "/api/now/table/incident", wantAuth: "Basic ", wantSay: "as user dssone",
		},
		{
			name: "Jira Cloud",
			dest: func(f *fakeVendor) Destination {
				return f.dest(KindJiraCloud, JiraConfig{ProjectKey: "SEC", Email: "bot@bank.example"}, "tok")
			},
			wantPath: "/rest/api/3/project/SEC", wantAuth: "Basic ", wantSay: "Security Operations",
		},
		{
			name: "Jira Data Center",
			dest: func(f *fakeVendor) Destination {
				return f.dest(KindJiraDC, JiraConfig{ProjectKey: "SEC"}, "pat")
			},
			wantPath: "/rest/api/2/project/SEC", wantAuth: "Bearer pat", wantSay: "project SEC",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeVendor(t)
			say, err := Test(context.Background(), tc.dest(f))
			if err != nil {
				t.Fatalf("Test: %v", err)
			}
			if !strings.Contains(say, tc.wantSay) {
				t.Errorf("said %q, want it to mention %q", say, tc.wantSay)
			}
			if len(f.requests) != 1 {
				t.Fatalf("made %d requests, want one read: %+v", len(f.requests), f.requests)
			}
			req := f.requests[0]
			if req.method != http.MethodGet || req.path != tc.wantPath || !strings.HasPrefix(req.auth, tc.wantAuth) {
				t.Errorf("request = %s %s %q", req.method, req.path, req.auth)
			}
		})
	}
}

func TestConnectionTestReportsARefusalWithoutTheCredential(t *testing.T) {
	f := newFakeVendor(t)
	f.refuse = http.StatusUnauthorized
	for _, dest := range []Destination{
		f.dest(KindServiceNow, ServiceNowConfig{Auth: "basic", Username: "u"}, "sekrit-pw"),
		f.dest(KindJiraCloud, JiraConfig{ProjectKey: "SEC", Email: "a@b.example"}, "sekrit-pw"),
	} {
		_, err := Test(context.Background(), dest)
		if err == nil || !strings.Contains(err.Error(), "401") {
			t.Errorf("%s: err = %v", dest.Kind, err)
		}
		if err != nil && strings.Contains(err.Error(), "sekrit") {
			t.Errorf("%s: the error carries the credential", dest.Kind)
		}
	}

	// A project the account cannot see is named in the answer.
	g := newFakeVendor(t)
	if _, err := Test(context.Background(), g.dest(KindJiraDC, JiraConfig{ProjectKey: "OPS"}, "pat")); err == nil ||
		!strings.Contains(err.Error(), "OPS") {
		t.Errorf("missing project: err = %v", err)
	}
}

// A webhook has nothing to read; sending a test notice would file a ticket.
func TestAWebhookCannotBeConnectionTested(t *testing.T) {
	f := newFakeVendor(t)
	if _, err := Test(context.Background(), Destination{Kind: KindWebhook, URL: f.srv.URL}); err == nil {
		t.Fatal("a webhook was tested")
	}
	if len(f.requests) != 0 {
		t.Errorf("a webhook test reached the receiver: %+v", f.requests)
	}
}

// TestConnectionTestSaysWhenDSSONEItselfDidNotConnect: a destination the
// address guard refuses never reaches the vendor, so the message must not
// say the vendor refused anything (live finding: "ServiceNow refused a read
// of the incident table: dial tcp 127.0.0.1:9: siem: ... loopback").
func TestConnectionTestSaysWhenDSSONEItselfDidNotConnect(t *testing.T) {
	f := newFakeVendor(t)
	dest := f.dest(KindServiceNow, ServiceNowConfig{Auth: "basic", Username: "dssone"}, "pw")
	dest.Reach = siem.ReachPublic
	dest.URL = "https://127.0.0.1:9/" // loopback: the public policy refuses it
	_, err := Test(context.Background(), dest)
	if err == nil {
		t.Fatal("a loopback destination under the public policy connected")
	}
	msg := err.Error()
	if strings.Contains(msg, "refused a read") {
		t.Errorf("blames ServiceNow for DSS ONE's own guard: %q", msg)
	}
	if !strings.Contains(msg, "could not reach ServiceNow") || !strings.Contains(msg, "loopback") ||
		!strings.Contains(msg, "address rules") {
		t.Errorf("message = %q", msg)
	}
	if len(f.requests) != 0 {
		t.Errorf("the vendor saw %d requests", len(f.requests))
	}
}
