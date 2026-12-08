package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// gaps security C1: the User-Agent (and a forwarded address) are bytes the
// client chose. One that is not UTF-8 -- or a long one cut inside a
// character -- used to make PostgreSQL refuse the audit insert, while the
// change it described still went through. Whatever the client sends, the
// audited change must leave its row.
func TestHostileClientHeadersCannotDropAuditRows(t *testing.T) {
	mail := &p8Mailer{}
	later := func() time.Time { return time.Now().AddDate(0, 0, 100) }
	f, svc := p8PackFixture(t, later, mail)

	// A link to download, issued the way a schedule issues one.
	if rec := f.postJSON(t, "/api/v1/report-schedules", "token-a", map[string]any{
		"name": "Monthly DPDP link", "framework_ids": []string{"dpdp"}, "cadence": "monthly",
		"delivery": "link", "format": "csv_zip", "recipients": []string{"auditor@firm.example"},
	}); rec.Code != http.StatusCreated {
		t.Fatalf("create link schedule: %d %s", rec.Code, rec.Body)
	}
	if err := svc.RunDue(context.Background()); err != nil {
		t.Fatalf("run due: %v", err)
	}
	// RunDue runs every due schedule on the tenant, including ones other
	// tests in this package left on the shared fixture: keep this test's.
	mail.mu.Lock()
	var sent []sentMail
	for _, m := range mail.sent {
		if m.To == "auditor@firm.example" {
			sent = append(sent, m)
		}
	}
	mail.mu.Unlock()
	if len(sent) != 1 {
		t.Fatalf("mail sent = %+v", sent)
	}
	link := p8LinkRE.FindStringSubmatch(sent[0].Body)
	if link == nil {
		t.Fatalf("no link in the email: %q", sent[0].Body)
	}

	// The second is 1 + 3*200 bytes: a cut at 512 falls inside a "€".
	agents := []struct{ name, ua, gate string }{
		{"invalid byte", "Mozilla/5.0 \xff", store.ChangeActionRetention},
		{"cut mid-character", "a" + strings.Repeat("€", 200), store.ChangeActionBilling},
		{"invalid and too long", strings.Repeat("\xfe", 700), store.ChangeActionBundlePublish},
	}
	linkDays := 1
	for _, agent := range agents {
		ua := agent.ua
		t.Run(agent.name, func(t *testing.T) {
			headers := map[string]string{"User-Agent": ua, "X-Forwarded-For": "203.0.113.9\xff"}
			steps := []struct {
				action string
				send   func() int
			}{
				// auditOn, after the change.
				{"domain.add", func() int {
					return f.accountJSON(t, http.MethodPost, "/api/v1/domains", "token-a",
						map[string]any{"domain": "c1-" + uuid.NewString()[:8] + ".example"}, headers).Code
				}},
				// auditChange, with before and after.
				{"report_pack.settings", func() int {
					linkDays++
					return f.accountJSON(t, http.MethodPut, "/api/v1/report-packs/settings", "token-a",
						map[string]any{"keep_days": 365, "link_days": linkDays}, headers).Code
				}},
				// AppendAuditTx, in the change's own transaction.
				{"change_approval.configure", func() int {
					return f.accountJSON(t, http.MethodPut, changeBackend+"/settings", "token-a",
						map[string]any{"action": agent.gate, "mode": store.ChangeModeTwoPerson}, headers).Code
				}},
				// The public link: the download is the audited act.
				{"report_pack.link_download", func() int {
					return f.accountJSON(t, http.MethodGet, "/public/report-packs/"+link[1], "", nil, headers).Code
				}},
			}
			for _, step := range steps {
				before := len(f.auditActions(t, f.tenantA.ID, step.action))
				code := step.send()
				if code >= 300 {
					t.Fatalf("%s: status %d", step.action, code)
				}
				rows := f.auditActions(t, f.tenantA.ID, step.action)
				if len(rows) != before+1 {
					t.Fatalf("%s succeeded (%d) with %d new audit rows, want 1", step.action, code, len(rows)-before)
				}
				got := rows[0] // newest first
				if !utf8.ValidString(got.UserAgent) || len(got.UserAgent) > 512 || got.UserAgent == "" {
					t.Errorf("%s: stored user agent %q (%d bytes) is not bounded valid UTF-8", step.action, got.UserAgent, len(got.UserAgent))
				}
				if !utf8.ValidString(got.IP) {
					t.Errorf("%s: stored address %q is not valid UTF-8", step.action, got.IP)
				}
			}
		})
	}
	if _, err := f.env.DB.VerifyAuditChain(context.Background(), f.tenantA.ID); err != nil {
		t.Errorf("chain no longer verifies: %v", err)
	}
}
