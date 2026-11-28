package automation

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/dataspace-security/dssone/internal/server/ticketing"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
	"github.com/google/uuid"
)

// fakeJira is a Jira Cloud site: it makes SEC-1, SEC-2, ... and answers
// each issue's status from done.
type fakeJira struct {
	srv *httptest.Server

	mu      sync.Mutex
	created []map[string]any
	done    map[string]bool
	next    int
}

func newFakeJira(t *testing.T) *fakeJira {
	f := &fakeJira{done: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.created = append(f.created, body)
			f.next++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": fmt.Sprint(10000 + f.next), "key": fmt.Sprintf("SEC-%d", f.next)})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/rest/api/3/issue/"):
			key := strings.TrimPrefix(r.URL.Path, "/rest/api/3/issue/")
			status, cat := "In Progress", "indeterminate"
			if f.done[key] {
				status, cat = "Done", "done"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"fields": map[string]any{
				"status": map[string]any{"name": status, "statusCategory": map[string]string{"key": cat}},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeJira) creates() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.created)
}

func (f *fakeJira) description(i int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := json.Marshal(f.created[i]["fields"].(map[string]any)["description"])
	return string(raw)
}

type sentMail struct{ to, subject, body string }

type fakeMailer struct {
	mu   sync.Mutex
	sent []sentMail
}

func (m *fakeMailer) Send(_ context.Context, to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, sentMail{to, subject, body})
	return nil
}

type fixture struct {
	t      *testing.T
	ctx    context.Context
	env    *storetest.Env
	db     *store.DB
	tenant store.Tenant
	device store.Device
	sealer pki.Sealer
	svc    *Service
	jira   *fakeJira
	mail   *fakeMailer
	hooks  *webhooks.Service
	now    time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "auto-"+uuid.NewString()[:8])
	device, err := env.DB.EnrollDevice(ctx, store.Device{TenantID: tenant.ID, MachineID: "AUTO-" + uuid.NewString()[:6],
		Hostname: "fin-laptop-07", OS: "windows"})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, ctx: ctx, env: env, db: env.DB, tenant: tenant, device: device, sealer: sealer,
		jira: newFakeJira(t), mail: &fakeMailer{}, now: time.Now()}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	f.hooks = webhooks.New(env.DB, sealer, siem.ReachPrivate, "https://console.example", time.Now)
	notifier := notify.New(env.DB, notify.Options{Sealer: sealer, Reach: siem.ReachPrivate, Log: quiet, SyncDelivery: true})
	f.svc = New(Options{DB: env.DB, Sealer: sealer, Reach: siem.ReachPrivate, Notify: notifier, Webhooks: f.hooks,
		Mailer: f.mail, BaseURL: "https://console.example/", Log: quiet, Now: func() time.Time { return f.now }})
	return f
}

// incident opens an incident through ingest's own store call, each on a
// device of its own so two incidents in one test are not correlated into
// one.
func (f *fixture) incident(user string, severity string, risk int) uuid.UUID {
	f.t.Helper()
	device, err := f.db.EnrollDevice(f.ctx, store.Device{TenantID: f.tenant.ID, MachineID: "INC-" + uuid.NewString()[:8],
		Hostname: "fin-laptop-07", OS: "windows"})
	if err != nil {
		f.t.Fatalf("enroll: %v", err)
	}
	res, err := f.db.IngestEvent(f.ctx, f.tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID, OccurredAt: time.Now().Add(-time.Minute), DedupeKey: uuid.NewString(),

		Channel: "usb", Operation: "copy", ActorUser: user, ObjectPath: `C:\Users\priya\Desktop\customers.csv`,
		Verdict: "block", Enforced: true, CreateIncident: true, Severity: severity,
		Matches: json.RawMessage(`{"aadhaar":{"count":12,"confidence":0.95},"pan":{"count":3,"confidence":0.9}}`),
	}, func(int) (int, json.RawMessage) { return risk, nil })
	if err != nil || res.IncidentID == nil {
		f.t.Fatalf("ingest: %v", err)
	}
	return *res.IncidentID
}

func (f *fixture) enqueue(id uuid.UUID, trigger, key string) {
	f.t.Helper()
	if err := f.db.EnqueueIncidentAutomation(f.ctx, f.tenant.ID, id, trigger, key); err != nil {
		f.t.Fatalf("enqueue: %v", err)
	}
}

// drain runs the worker until this tenant's queue is empty. Other tenants'
// rows on a shared database are worked too, which is harmless.
func (f *fixture) drain() {
	f.t.Helper()
	for i := 0; i < 20 && f.svc.ProcessDue(f.ctx) > 0; i++ {
	}
}

func (f *fixture) jiraDestination(name string, mutate func(*store.TicketingDestination)) store.TicketingDestination {
	f.t.Helper()
	secret, err := f.sealer.Seal(f.ctx, []byte("atlassian-api-token"))
	if err != nil {
		f.t.Fatal(err)
	}
	cfg, _ := json.Marshal(ticketing.JiraConfig{ProjectKey: "SEC", IssueType: "Task", Email: "dlp-bot@bank.example"})
	d := store.TicketingDestination{TenantID: f.tenant.ID, Name: name, URL: f.jira.srv.URL, Enabled: true,
		Kind: ticketing.KindJiraCloud, Config: cfg, SecretSealed: secret, MinSeverity: "high"}
	if mutate != nil {
		mutate(&d)
	}
	saved, err := f.db.PutTicketingDestination(f.ctx, d, nil)
	if err != nil {
		f.t.Fatalf("put destination: %v", err)
	}
	return saved
}

func (f *fixture) tickets(id uuid.UUID) []store.IncidentTicket {
	f.t.Helper()
	m, err := f.db.IncidentTicketsFor(f.ctx, f.tenant.ID, []uuid.UUID{id})
	if err != nil {
		f.t.Fatal(err)
	}
	return m[id]
}

func (f *fixture) pseudonymsOn() {
	f.t.Helper()
	key, err := people.NewResolver(f.db, f.sealer).NewKey(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.db.SetPrivacySettings(f.ctx, f.tenant.ID, store.PrivacySettings{CoachingEnabled: true, PseudonymiseUsers: true},
		key, nil, time.Now()); err != nil {
		f.t.Fatalf("pseudonyms on: %v", err)
	}
}

func TestAnOpeningIncidentGetsOneRecordPerAutoCreatingDestination(t *testing.T) {
	f := newFixture(t)
	f.jiraDestination("jira-sec", func(d *store.TicketingDestination) { d.AutoCreate = true; d.MinRisk = 60 })
	f.pseudonymsOn()

	high := f.incident(`CORP\priya`, "high", 85)
	low := f.incident(`CORP\ravi`, "low", 85)
	f.enqueue(high, store.TriggerOpened, "opened")
	f.enqueue(low, store.TriggerOpened, "opened")
	f.drain()

	got := f.tickets(high)
	if len(got) != 1 || got[0].ExternalKey != "SEC-1" || got[0].State != "open" || got[0].Source != SourceAuto {
		t.Fatalf("tickets = %+v", got)
	}
	if got[0].ExternalURL != f.jira.srv.URL+"/browse/SEC-1" {
		t.Errorf("url = %s", got[0].ExternalURL)
	}
	if n := len(f.tickets(low)); n != 0 {
		t.Errorf("a low-severity incident got %d records past a high floor", n)
	}

	desc := f.jira.description(0)
	if strings.Contains(desc, "priya") {
		t.Errorf("the ticket names the user while pseudonyms are on: %s", desc)
	}
	if !regexp.MustCompile(`User [0-9A-F]{6}`).MatchString(desc) || !strings.Contains(desc, "aadhaar x12") {
		t.Errorf("description = %s", desc)
	}
	if strings.Contains(desc, "customers.csv") || strings.Contains(desc, `Users\\priya`) {
		t.Errorf("the ticket carries the file path: %s", desc)
	}

	// The same occurrence again, and a reopen: still one record.
	f.enqueue(high, store.TriggerOpened, "opened")
	f.enqueue(high, store.TriggerOpened, "reopened:1")
	f.drain()
	if n := f.jira.creates(); n != 1 {
		t.Errorf("Jira received %d creates, want 1", n)
	}

	// An analyst's click on the same destination returns the record.
	dest, _ := f.db.TicketingDestinationByName(f.ctx, f.tenant.ID, "jira-sec")
	row, created, err := f.svc.FileTicket(f.ctx, f.tenant.ID, high, dest, SourceAnalyst, nil, "analyst@bank.example")
	if err != nil || created || row.ExternalKey != "SEC-1" {
		t.Errorf("analyst click: %+v created=%v err=%v", row, created, err)
	}
}

func TestARecordResolvedInJiraResolvesTheIncidentOnce(t *testing.T) {
	f := newFixture(t)
	f.jiraDestination("jira-resolve", func(d *store.TicketingDestination) {
		d.AutoCreate, d.OnExternalResolve, d.ResolveAs = true, "resolve", "true_positive"
	})
	id := f.incident(`CORP\priya`, "high", 90)
	f.enqueue(id, store.TriggerOpened, "opened")
	f.drain()

	if err := f.svc.SyncTickets(f.ctx); err != nil {
		t.Fatal(err)
	}
	if inc, _ := f.db.GetIncident(f.ctx, f.tenant.ID, id); inc.Status == "resolved" {
		t.Fatal("an in-progress issue resolved the incident")
	}

	f.jira.mu.Lock()
	f.jira.done["SEC-1"] = true
	f.jira.mu.Unlock()
	if err := f.svc.SyncTickets(f.ctx); err != nil {
		t.Fatal(err)
	}
	inc, _ := f.db.GetIncident(f.ctx, f.tenant.ID, id)
	if inc.Status != "resolved" || inc.Resolution == nil || *inc.Resolution != "true_positive" || inc.ResolvedBy != nil {
		t.Fatalf("incident = %s %v %v", inc.Status, inc.Resolution, inc.ResolvedBy)
	}
	tk := f.tickets(id)[0]
	if tk.State != "resolved" || tk.ExternalStatus != "Done" || tk.AppliedAt == nil {
		t.Errorf("ticket = %+v", tk)
	}
	notes, _ := f.db.ListIncidentNotes(f.ctx, f.tenant.ID, id)
	resolvedNotes := 0
	for _, n := range notes {
		if strings.Contains(n.Body, "was resolved there") {
			resolvedNotes++
		}
	}
	if resolvedNotes != 1 {
		t.Errorf("resolve notes = %d, want 1 (%+v)", resolvedNotes, notes)
	}
	dest, _ := f.db.TicketingDestinationByName(f.ctx, f.tenant.ID, "jira-resolve")
	if dest.LastSyncAt == nil || dest.LastSyncError != "" {
		t.Errorf("sync health = %v %q", dest.LastSyncAt, dest.LastSyncError)
	}
}

func TestAnnotateOnlyLeavesTheIncidentOpen(t *testing.T) {
	f := newFixture(t)
	f.jiraDestination("jira-note", func(d *store.TicketingDestination) { d.AutoCreate = true })
	id := f.incident(`CORP\priya`, "critical", 95)
	f.enqueue(id, store.TriggerOpened, "opened")
	f.drain()
	f.jira.mu.Lock()
	f.jira.done["SEC-1"] = true
	f.jira.mu.Unlock()
	if err := f.svc.SyncTickets(f.ctx); err != nil {
		t.Fatal(err)
	}
	if inc, _ := f.db.GetIncident(f.ctx, f.tenant.ID, id); inc.Status == "resolved" {
		t.Error("annotate-only resolved the incident")
	}
	notes, _ := f.db.ListIncidentNotes(f.ctx, f.tenant.ID, id)
	found := false
	for _, n := range notes {
		found = found || strings.Contains(n.Body, "SEC-1 was resolved there")
	}
	if !found {
		t.Errorf("no note: %+v", notes)
	}
}

func TestAPlaybookRunsItsStepsOnceAndRecordsTheRun(t *testing.T) {
	f := newFixture(t)
	f.jiraDestination("jira-pb", nil) // files only when a step asks
	f.pseudonymsOn()
	analyst, err := f.db.CreateUser(f.ctx, store.User{TenantID: f.tenant.ID, Email: "analyst-" + uuid.NewString()[:6] + "@bank.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}

	var hookMu sync.Mutex
	var hookBodies []map[string]any
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		hookMu.Lock()
		hookBodies = append(hookBodies, b)
		hookMu.Unlock()
	}))
	defer receiver.Close()
	secret, _ := f.sealer.Seal(f.ctx, []byte("whsec_test"))
	endpoint, err := f.db.CreateWebhookEndpoint(f.ctx, store.WebhookEndpoint{TenantID: f.tenant.ID, URL: receiver.URL, SecretSealed: secret, Events: []string{}})
	if err != nil {
		t.Fatal(err)
	}

	gone := uuid.New()
	steps, _ := json.Marshal([]Step{
		{Type: StepTag, Tag: "auto:usb"},
		{Type: StepAssign, UserID: &analyst.ID},
		{Type: StepTicket, Destination: "jira-pb"},
		{Type: StepWebhook, EndpointID: &endpoint.ID},
		{Type: StepNotify, RouteID: &gone},
	})
	minRisk := 70
	pb, err := f.db.SavePlaybook(f.ctx, store.Playbook{TenantID: f.tenant.ID, Name: "USB exfil", Enabled: true,
		Triggers: []string{store.TriggerOpened}, MinSeverity: "high", MinRisk: &minRisk, Channels: []string{"usb"}, Steps: steps}, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := json.Marshal([]Step{{Type: StepTag, Tag: "never"}})
	if _, err := f.db.SavePlaybook(f.ctx, store.Playbook{TenantID: f.tenant.ID, Name: "Escalations only", Enabled: true,
		Triggers: []string{store.TriggerEscalated}, Steps: other}, nil); err != nil {
		t.Fatal(err)
	}

	id := f.incident(`CORP\priya`, "high", 88)
	f.enqueue(id, store.TriggerOpened, "opened")
	f.drain()
	f.enqueue(id, store.TriggerOpened, "opened") // a retried row: nothing runs twice
	f.drain()

	runs, err := f.db.ListPlaybookRuns(f.ctx, f.tenant.ID, nil, &id, 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
	run := runs[0]
	if run.PlaybookID != pb.ID || run.Status != "partial" || run.FinishedAt == nil {
		t.Errorf("run = %+v", run)
	}
	var results []StepResult
	_ = json.Unmarshal(run.Results, &results)
	if len(results) != 5 {
		t.Fatalf("results = %+v", results)
	}
	for i, want := range []bool{true, true, true, true, false} {
		if results[i].OK != want {
			t.Errorf("step %d (%s) ok = %v: %s", i+1, results[i].Type, results[i].OK, results[i].Detail)
		}
	}
	if !strings.Contains(results[4].Detail, "no longer exists") {
		t.Errorf("notify detail = %q", results[4].Detail)
	}

	inc, _ := f.db.GetIncident(f.ctx, f.tenant.ID, id)
	if inc.AssignedTo == nil || *inc.AssignedTo != analyst.ID {
		t.Errorf("assigned to %v", inc.AssignedTo)
	}
	if len(inc.Tags) != 1 || inc.Tags[0] != "auto:usb" {
		t.Errorf("tags = %v", inc.Tags)
	}
	if tk := f.tickets(id); len(tk) != 1 || tk[0].Source != SourcePlaybook || f.jira.creates() != 1 {
		t.Errorf("tickets = %+v, creates %d", tk, f.jira.creates())
	}

	f.hooks.DeliverDue(f.ctx)
	hookMu.Lock()
	defer hookMu.Unlock()
	if len(hookBodies) != 1 || hookBodies[0]["event"] != webhooks.EventPlaybookStep {
		t.Fatalf("webhook bodies = %v", hookBodies)
	}
	data := hookBodies[0]["data"].(map[string]any)
	if data["playbook"] != "USB exfil" || strings.Contains(fmt.Sprint(data["actor_user"]), "priya") {
		t.Errorf("webhook data = %v", data)
	}

	entries, _ := f.db.ListAuditEntries(f.ctx, f.tenant.ID, store.AuditFilter{Action: "playbook.run"})
	if len(entries) != 1 {
		t.Errorf("playbook.run audit entries = %d", len(entries))
	}
}

func TestPlaybookMatchingAndStepValidation(t *testing.T) {
	risk := 50
	pol := uuid.New()
	pb := store.Playbook{Enabled: true, Triggers: []string{"opened"}, MinSeverity: "medium", MinRisk: &risk,
		PolicyIDs: []uuid.UUID{pol}, Channels: []string{"usb", "email"}}
	inc := store.Incident{Severity: "high", RiskScore: 60, PolicyID: &pol, Channel: "email"}
	if !Matches(pb, inc, "opened") {
		t.Error("a matching incident did not match")
	}
	for name, mod := range map[string]func(*store.Incident){
		"severity": func(i *store.Incident) { i.Severity = "low" },
		"risk":     func(i *store.Incident) { i.RiskScore = 10 },
		"policy":   func(i *store.Incident) { other := uuid.New(); i.PolicyID = &other },
		"channel":  func(i *store.Incident) { i.Channel = "web" },
	} {
		c := inc
		mod(&c)
		if Matches(pb, c, "opened") {
			t.Errorf("%s: matched", name)
		}
	}
	if Matches(pb, inc, "escalated") {
		t.Error("matched a trigger it does not run on")
	}

	for _, bad := range []string{`[]`, `[{"type":"isolate"}]`, `[{"type":"tag","tag":"Has Caps!"}]`, `[{"type":"notify"}]`, `{}`} {
		if _, err := ParseSteps(json.RawMessage(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseSteps(json.RawMessage(`[{"type":"isolate"}]`)); err == nil || !strings.Contains(err.Error(), "device actions") {
		t.Errorf("device action error = %v", err)
	}
}

// --- Clean-up tasks ----------------------------------------------------------

func (f *fixture) finding(path string) store.Finding {
	f.t.Helper()
	if _, err := f.db.UpsertFindings(f.ctx, f.tenant.ID, "gen-1", []store.IncomingFinding{{
		DeviceID: f.device.ID, Path: path, SizeBytes: 4096, Label: "RESTRICTED",
		Matches: json.RawMessage(`{"aadhaar": 412, "pan": 38}`), Datasets: json.RawMessage(`[]`),
	}}); err != nil {
		f.t.Fatal(err)
	}
	found, err := f.db.ListFindings(f.ctx, f.tenant.ID, store.FindingFilter{DeviceID: &f.device.ID})
	if err != nil {
		f.t.Fatal(err)
	}
	for _, x := range found {
		if x.Path == path {
			return x
		}
	}
	f.t.Fatalf("finding %s not stored", path)
	return store.Finding{}
}

var linkRe = regexp.MustCompile(`https://console\.example/cleanup#(\S+)`)

func TestACleanupTaskEmailsItsOwnerALinkThatWorksOnce(t *testing.T) {
	f := newFixture(t)
	owner := "priya." + uuid.NewString()[:6]
	if _, err := f.db.CreateUser(f.ctx, store.User{TenantID: f.tenant.ID, Email: owner + "@bank.example", Role: "analyst"}); err != nil {
		t.Fatal(err)
	}
	path := `C:\Users\` + owner + `\Documents\customers.csv`
	fd := f.finding(path)

	task, created, err := f.svc.CreateCleanupTask(f.ctx, f.tenant.ID, fd, store.CleanupMove, nil, true)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	if task.OwnerEmail != owner+"@bank.example" || task.NotifiedAt == nil || task.NotifyError != "" {
		t.Fatalf("task = %+v", task)
	}
	if strings.Join(task.DataTypes, ",") != "aadhaar,pan" {
		t.Errorf("data types = %v", task.DataTypes)
	}
	if len(f.mail.sent) != 1 || f.mail.sent[0].to != owner+"@bank.example" {
		t.Fatalf("mail = %+v", f.mail.sent)
	}
	body := f.mail.sent[0].body
	if !strings.Contains(body, path) || !strings.Contains(body, "aadhaar, pan") || !strings.Contains(body, "approved store") {
		t.Errorf("body = %s", body)
	}
	if strings.Contains(body, "412") {
		t.Errorf("the email carries match counts from the file: %s", body)
	}
	m := linkRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no link in %s", body)
	}
	first := m[1]

	got, err := f.svc.VerifyLink(f.ctx, first)
	if err != nil || got.ID != task.ID {
		t.Fatalf("verify: %+v %v", got, err)
	}
	// A second open task for the same file is the first one.
	if again, created, _ := f.svc.CreateCleanupTask(f.ctx, f.tenant.ID, fd, store.CleanupDelete, nil, true); created || again.ID != task.ID {
		t.Errorf("a second task was opened for the same file")
	}

	// Tampering, and a newer link, retire it.
	if _, err := f.svc.VerifyLink(f.ctx, first[:len(first)-2]+"AA"); err != ErrBadLink {
		t.Errorf("tampered link: %v", err)
	}
	if _, err := f.svc.SendCleanupLink(f.ctx, task); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.VerifyLink(f.ctx, first); err != ErrBadLink {
		t.Errorf("a superseded link still works: %v", err)
	}
	second := linkRe.FindStringSubmatch(f.mail.sent[1].body)[1]
	if _, err := f.svc.VerifyLink(f.ctx, second); err != nil {
		t.Fatalf("newest link: %v", err)
	}
	f.now = time.Now().Add(LinkTTL + time.Hour)
	if _, err := f.svc.VerifyLink(f.ctx, second); err != ErrBadLink {
		t.Errorf("an expired link works: %v", err)
	}
	f.now = time.Now()

	done, err := f.db.SetCleanupTaskStatus(f.ctx, f.tenant.ID, task.ID, store.CleanupDone, "owner", nil, "deleted it", true)
	if err != nil || done.Status != store.CleanupDone || done.ResolvedVia != "owner" {
		t.Fatalf("confirm: %+v %v", done, err)
	}
	if _, err := f.db.SetCleanupTaskStatus(f.ctx, f.tenant.ID, task.ID, store.CleanupDone, "owner", nil, "", true); err != store.ErrCleanupNotOpen {
		t.Errorf("a closed task confirmed again: %v", err)
	}
}

func TestACleanupTaskWithNoMatchingOwnerIsNotEmailed(t *testing.T) {
	f := newFixture(t)
	fd := f.finding(`D:\exports\all-customers-` + uuid.NewString()[:6] + `.csv`)
	task, created, err := f.svc.CreateCleanupTask(f.ctx, f.tenant.ID, fd, store.CleanupEncrypt, nil, true)
	if err != nil || !created {
		t.Fatal(err)
	}
	if task.OwnerEmail != "" || task.NotifiedAt != nil || !strings.Contains(task.NotifyError, "No account matches") {
		t.Errorf("task = %+v", task)
	}
	if len(f.mail.sent) != 0 {
		t.Errorf("emailed %d", len(f.mail.sent))
	}
}

func TestARescanThatNoLongerFindsTheFileClosesItsTask(t *testing.T) {
	f := newFixture(t)
	fd := f.finding(`D:\exports\gone-` + uuid.NewString()[:6] + `.csv`)
	task, _, err := f.svc.CreateCleanupTask(f.ctx, f.tenant.ID, fd, store.CleanupDelete, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.RetireStaleFindings(f.ctx, f.tenant.ID, f.device.ID, "gen-2", time.Now()); err != nil {
		t.Fatal(err)
	}
	after, _ := f.db.GetCleanupTask(f.ctx, f.tenant.ID, task.ID)
	if after.Status != store.CleanupDone || after.ResolvedVia != "rescan" || after.FilePresent {
		t.Errorf("after rescan: %+v", after)
	}
}

func TestPlaybookDeviceGroupAndSLAConditions(t *testing.T) {
	finance, sales := uuid.New(), uuid.New()
	pb := store.Playbook{Enabled: true, Triggers: []string{"opened", "escalated"}, DeviceGroupIDs: []uuid.UUID{finance}}
	inc := store.Incident{Severity: "high", RiskScore: 70}
	if !MatchesOnDevice(pb, inc, "opened", &finance) {
		t.Error("an incident on a Finance device did not match")
	}
	if MatchesOnDevice(pb, inc, "opened", &sales) || MatchesOnDevice(pb, inc, "opened", nil) || Matches(pb, inc, "opened") {
		t.Error("a device-group playbook matched outside its groups")
	}

	sla := store.Playbook{Enabled: true, Triggers: []string{"escalated"}, SLABreached: true}
	if MatchesOnDevice(sla, inc, "escalated", nil) {
		t.Error("an escalation for risk alone matched an SLA playbook")
	}
	now := time.Now()
	inc.EscalatedAt = &now
	if !MatchesOnDevice(sla, inc, "escalated", nil) {
		t.Error("an incident past its SLA did not match")
	}
}
