package reportpack_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/mailer"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// --- Cadence arithmetic -----------------------------------------------------

func TestNextRunLandsOnTheNextBoundary(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, tc := range []struct{ cadence, after, want string }{
		// 2026-11-24 is a Tuesday.
		{"weekly", "2026-11-24T10:00:00Z", "2026-11-30T02:00:00Z"},
		{"weekly", "2026-11-30T01:59:00Z", "2026-11-30T02:00:00Z"},
		{"weekly", "2026-11-30T02:00:00Z", "2026-12-07T02:00:00Z"},
		{"monthly", "2026-11-24T10:00:00Z", "2026-12-01T02:00:00Z"},
		{"monthly", "2026-12-01T02:00:00Z", "2027-01-01T02:00:00Z"},
		{"monthly", "2026-12-01T01:00:00Z", "2026-12-01T02:00:00Z"},
		{"quarterly", "2026-11-24T10:00:00Z", "2027-01-01T02:00:00Z"},
		{"quarterly", "2027-01-01T02:00:00Z", "2027-04-01T02:00:00Z"},
		{"quarterly", "2026-07-01T00:30:00Z", "2026-07-01T02:00:00Z"},
	} {
		if got := reportpack.NextRun(tc.cadence, at(tc.after)); !got.Equal(at(tc.want)) {
			t.Errorf("NextRun(%s, %s) = %s, want %s", tc.cadence, tc.after, got.Format(time.RFC3339), tc.want)
		}
	}
}

func TestPeriodForIsTheCompletePeriodBeforeTheRun(t *testing.T) {
	d := func(s string) time.Time { v, _ := time.Parse(time.DateOnly, s); return v }
	for _, tc := range []struct{ cadence, run, from, to string }{
		{"weekly", "2026-11-30", "2026-11-23", "2026-11-29"},
		{"monthly", "2026-12-01", "2026-11-01", "2026-11-30"},
		{"quarterly", "2027-01-01", "2026-10-01", "2026-12-31"},
		{"quarterly", "2026-04-01", "2026-01-01", "2026-03-31"},
	} {
		from, to := reportpack.PeriodFor(tc.cadence, d(tc.run).Add(2*time.Hour))
		if !from.Equal(d(tc.from)) || !to.Equal(d(tc.to)) {
			t.Errorf("PeriodFor(%s, %s) = %s..%s, want %s..%s", tc.cadence, tc.run,
				from.Format(time.DateOnly), to.Format(time.DateOnly), tc.from, tc.to)
		}
	}
}

// --- Fakes ------------------------------------------------------------------

// clock is a settable time source.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time   { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Set(t time.Time)  { c.mu.Lock(); c.now = t; c.mu.Unlock() }
func newClock(t time.Time) *clock { return &clock{now: t} }
func quiet() *slog.Logger         { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
func date(y int, m time.Month, d int) time.Time {
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
}

type sentMail struct {
	to, subject, body string
	attachments       []mailer.Attachment
}

// fakeMailer records every message and fails for the addresses in failFor.
type fakeMailer struct {
	mu      sync.Mutex
	sent    []sentMail
	failFor map[string]bool
}

func (m *fakeMailer) Send(_ context.Context, to, subject, body string) error {
	return m.SendWithAttachments(context.Background(), to, subject, body, nil)
}

func (m *fakeMailer) SendWithAttachments(_ context.Context, to, subject, body string, a []mailer.Attachment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failFor[to] {
		return errors.New("relay refused the recipient")
	}
	m.sent = append(m.sent, sentMail{to: to, subject: subject, body: body, attachments: a})
	return nil
}

func (m *fakeMailer) messages() []sentMail {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]sentMail(nil), m.sent...)
}

// plainMailer cannot attach: it wraps a fakeMailer without promoting its
// SendWithAttachments.
type plainMailer struct{ inner fakeMailer }

func (m *plainMailer) Send(ctx context.Context, to, subject, body string) error {
	return m.inner.Send(ctx, to, subject, body)
}

func (m *plainMailer) messages() []sentMail { return m.inner.messages() }

// evaluator returns the real catalogue with every probe satisfied, and counts
// its calls.
type evaluator struct {
	mu    sync.Mutex
	calls int
}

func (e *evaluator) Evaluate(context.Context, uuid.UUID) ([]compliance.FrameworkStatus, error) {
	e.mu.Lock()
	e.calls++
	e.mu.Unlock()
	return frameworksAll(compliance.StatusSatisfied), nil
}

func frameworksAll(status compliance.Status) []compliance.FrameworkStatus {
	var out []compliance.FrameworkStatus
	for _, fw := range compliance.Frameworks() {
		fs := compliance.FrameworkStatus{ID: fw.ID, Name: fw.Name, Authority: fw.Authority}
		for _, c := range fw.Controls {
			cs := compliance.ControlStatus{Ref: c.Ref, Title: c.Title, Requirement: c.Requirement,
				Severity: c.Severity, Status: status, Findings: []compliance.Finding{}}
			if len(c.Probes) == 0 {
				cs.Status = compliance.StatusManual
				fs.Summary.Manual++
			} else if status == compliance.StatusSatisfied {
				fs.Summary.Satisfied++
			} else {
				fs.Summary.Gaps++
			}
			for _, p := range c.Probes {
				cs.Findings = append(cs.Findings, compliance.Finding{ProbeID: p, Status: status,
					Summary: "measured by " + p, MeasuredAt: time.Now()})
			}
			fs.Controls = append(fs.Controls, cs)
			fs.Summary.Total++
		}
		out = append(out, fs)
	}
	return out
}

// snapshot files one day's evaluation the way compliance.Snapshotter does.
func snapshot(t *testing.T, db *store.DB, tenantID uuid.UUID, on time.Time, status compliance.Status) {
	t.Helper()
	doc, err := json.Marshal(map[string]any{"frameworks": frameworksAll(status), "evaluated_at": on})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.PutComplianceSnapshot(context.Background(), store.ComplianceSnapshot{
		TenantID: tenantID, TakenOn: on, Document: doc, Total: 1,
	}); err != nil {
		t.Fatalf("put snapshot: %v", err)
	}
}

func packsFor(t *testing.T, db *store.DB, tenantID uuid.UUID) []store.ReportPack {
	t.Helper()
	packs, err := db.ListReportPacks(context.Background(), tenantID, 500)
	if err != nil {
		t.Fatalf("list packs: %v", err)
	}
	return packs
}

// --- On demand ----------------------------------------------------------------

func TestGenerateStoresOnePackPerFrameworkWithItsHash(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "packs")
	clk := newClock(time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC))
	snapshot(t, env.DB, tenant.ID, date(2026, 11, 3), compliance.StatusSatisfied)
	snapshot(t, env.DB, tenant.ID, date(2026, 11, 4), compliance.StatusGap)
	snapshot(t, env.DB, tenant.ID, date(2026, 10, 1), compliance.StatusGap) // outside the period

	svc := reportpack.New(env.DB, &evaluator{}, reportpack.Options{Now: clk.Now, Log: quiet()})
	packs, err := svc.Generate(ctx, reportpack.Request{
		TenantID: tenant.ID, FrameworkIDs: []string{"sebi-cscrf", "irdai-ics", "dpdp"},
		From: date(2026, 11, 1), To: date(2026, 11, 23), ByLabel: "auditor@packs.example", By: nil,
	})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if len(packs) != 3 {
		t.Fatalf("got %d packs, want one per framework (3)", len(packs))
	}
	for _, p := range packs {
		if p.Trigger != "on_demand" || p.ScheduleID != nil {
			t.Errorf("%s: trigger %q schedule %v, want an on-demand pack", p.FrameworkID, p.Trigger, p.ScheduleID)
		}
		stored, err := env.DB.ReportPackPDF(ctx, tenant.ID, p.ID)
		if err != nil {
			t.Fatalf("read pack: %v", err)
		}
		sum := sha256.Sum256(stored.PDF)
		if !bytes.Equal(sum[:], stored.SHA256) || stored.SizeBytes != len(stored.PDF) {
			t.Errorf("%s: stored hash/size do not match the stored PDF", p.FrameworkID)
		}
		if !bytes.HasPrefix(stored.PDF, []byte("%PDF-1.4")) {
			t.Errorf("%s: stored pack is not a PDF", p.FrameworkID)
		}
		// Two recorded days in the period, the October one left out.
		if !bytes.Contains(stored.PDF, []byte("2 daily snapshot\\(s\\) were recorded in this period")) {
			t.Errorf("%s: pack does not count the two snapshots inside the period", p.FrameworkID)
		}
		if !bytes.Contains(stored.PDF, []byte("Generated by: auditor@packs.example")) {
			t.Errorf("%s: cover page does not say who generated it", p.FrameworkID)
		}
		if p.PeriodFrom != date(2026, 11, 1) || p.PeriodTo != date(2026, 11, 23) {
			t.Errorf("%s: period %v..%v", p.FrameworkID, p.PeriodFrom, p.PeriodTo)
		}
	}
	if got := packsFor(t, env.DB, tenant.ID); len(got) != 3 {
		t.Errorf("history lists %d packs, want 3", len(got))
	}
}

func TestGenerateRefusesABadRequest(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "packs-bad")
	clk := newClock(time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC))
	svc := reportpack.New(env.DB, &evaluator{}, reportpack.Options{Now: clk.Now, Log: quiet()})
	for name, req := range map[string]reportpack.Request{
		"no frameworks":     {FrameworkIDs: nil, From: date(2026, 11, 1), To: date(2026, 11, 2)},
		"unknown framework": {FrameworkIDs: []string{"sox"}, From: date(2026, 11, 1), To: date(2026, 11, 2)},
		"duplicate":         {FrameworkIDs: []string{"dpdp", "dpdp"}, From: date(2026, 11, 1), To: date(2026, 11, 2)},
		"backwards":         {FrameworkIDs: []string{"dpdp"}, From: date(2026, 11, 5), To: date(2026, 11, 2)},
		"future":            {FrameworkIDs: []string{"dpdp"}, From: date(2026, 11, 1), To: date(2026, 12, 2)},
		"too long":          {FrameworkIDs: []string{"dpdp"}, From: date(2024, 1, 1), To: date(2026, 11, 2)},
	} {
		req.TenantID = tenant.ID
		if _, err := svc.Generate(context.Background(), req); !errors.Is(err, reportpack.ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

// --- The schedule runner ------------------------------------------------------

func newSchedule(t *testing.T, db *store.DB, tenantID uuid.UUID, s store.ReportSchedule) store.ReportSchedule {
	t.Helper()
	s.TenantID = tenantID
	s.Enabled = true
	out, err := db.CreateReportSchedule(context.Background(), s)
	if err != nil {
		t.Fatalf("create schedule: %v", err)
	}
	return out
}

// TestScheduleRunsOncePerPeriodAndEmailsThePacks drives the runner with a
// fake clock and mailer: nothing before the boundary, one run at it (one
// PDF per framework, attached, to every recipient), nothing more on a
// second pass, and the next run a month on.
func TestScheduleRunsOncePerPeriodAndEmailsThePacks(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "packs_sched")
	ctx := context.Background()
	tenant := env.NewTenant(t, "sched")
	snapshot(t, env.DB, tenant.ID, date(2026, 11, 10), compliance.StatusSatisfied)

	clk := newClock(time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC))
	mail := &fakeMailer{}
	svc := reportpack.New(env.DB, &evaluator{}, reportpack.Options{
		Mail: mail, Now: clk.Now, Log: quiet(), ConsoleURL: "https://dlp.example.in/app/"})

	sc := newSchedule(t, env.DB, tenant.ID, store.ReportSchedule{
		Name: "Monthly regulator pack", FrameworkIDs: []string{"rbi-csf", "sebi-cscrf"},
		Cadence: "monthly", Delivery: "email",
		Recipients: []string{"ciso@sched.example", "auditor@firm.example"},
		NextRunAt:  reportpack.NextRun("monthly", clk.Now()),
	})
	if want := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC); !sc.NextRunAt.Equal(want) {
		t.Fatalf("next run %s, want %s", sc.NextRunAt, want)
	}

	// Before the boundary: nothing.
	if err := svc.RunDue(ctx); err != nil {
		t.Fatalf("run before due: %v", err)
	}
	if n := len(packsFor(t, env.DB, tenant.ID)); n != 0 {
		t.Fatalf("%d packs before the schedule was due", n)
	}

	// At the boundary: one run.
	clk.Set(time.Date(2026, 12, 1, 2, 5, 0, 0, time.UTC))
	if err := svc.RunDue(ctx); err != nil {
		t.Fatalf("run at due: %v", err)
	}
	packs := packsFor(t, env.DB, tenant.ID)
	if len(packs) != 2 {
		t.Fatalf("got %d packs, want one per framework (2)", len(packs))
	}
	for _, p := range packs {
		if p.Trigger != "scheduled" || p.ScheduleID == nil || *p.ScheduleID != sc.ID {
			t.Errorf("%s: not attributed to the schedule: %+v", p.FrameworkID, p)
		}
		if p.ScheduleName != "Monthly regulator pack" {
			t.Errorf("%s: schedule name %q", p.FrameworkID, p.ScheduleName)
		}
		if p.PeriodFrom != date(2026, 11, 1) || p.PeriodTo != date(2026, 11, 30) {
			t.Errorf("%s: period %v..%v, want November", p.FrameworkID, p.PeriodFrom, p.PeriodTo)
		}
		if strings.Join(p.EmailedTo, ",") != "ciso@sched.example,auditor@firm.example" || p.EmailError != "" {
			t.Errorf("%s: emailed_to %v error %q", p.FrameworkID, p.EmailedTo, p.EmailError)
		}
	}
	msgs := mail.messages()
	if len(msgs) != 2 {
		t.Fatalf("sent %d messages, want one per recipient (2)", len(msgs))
	}
	for _, m := range msgs {
		if len(m.attachments) != 2 {
			t.Errorf("message to %s carries %d attachments, want 2", m.to, len(m.attachments))
		}
		for _, a := range m.attachments {
			if a.ContentType != "application/pdf" || !bytes.HasPrefix(a.Data, []byte("%PDF-1.4")) ||
				!strings.HasSuffix(a.Filename, "-2026-11-01-to-2026-11-30.pdf") {
				t.Errorf("attachment %q (%s) is not the period's PDF", a.Filename, a.ContentType)
			}
		}
		if !strings.Contains(m.subject, "Monthly regulator pack") ||
			!strings.Contains(m.body, "https://dlp.example.in/app/report-packs") {
			t.Errorf("message to %s: subject %q body %q", m.to, m.subject, m.body)
		}
	}

	// A second pass at the same moment -- another replica, or the next tick --
	// finds nothing due.
	if err := svc.RunDue(ctx); err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if n := len(packsFor(t, env.DB, tenant.ID)); n != 2 {
		t.Errorf("a second pass produced more packs: %d", n)
	}
	got, err := env.DB.GetReportSchedule(ctx, tenant.ID, sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC); !got.NextRunAt.Equal(want) {
		t.Errorf("next run after the December run is %s, want %s", got.NextRunAt, want)
	}
	if got.LastRunAt == nil || got.LastError != "" {
		t.Errorf("last run %v error %q", got.LastRunAt, got.LastError)
	}
}

// TestConcurrentReplicasRunAScheduleOnce: two services on one database,
// passing at the same moment, produce one set of packs and one email per
// recipient.
func TestConcurrentReplicasRunAScheduleOnce(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "packs_race")
	ctx := context.Background()
	tenant := env.NewTenant(t, "race")
	clk := newClock(time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC))
	mail := &fakeMailer{}
	newSchedule(t, env.DB, tenant.ID, store.ReportSchedule{
		Name: "Weekly", FrameworkIDs: []string{"cert-in"}, Cadence: "weekly", Delivery: "email",
		Recipients: []string{"soc@race.example"}, NextRunAt: time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC),
	})

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		svc := reportpack.New(env.DB, &evaluator{}, reportpack.Options{Mail: mail, Now: clk.Now, Log: quiet()})
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := svc.RunDue(ctx); err != nil {
				t.Errorf("replica pass: %v", err)
			}
		}()
	}
	wg.Wait()

	if n := len(packsFor(t, env.DB, tenant.ID)); n != 1 {
		t.Errorf("four replicas produced %d packs, want 1", n)
	}
	if n := len(mail.messages()); n != 1 {
		t.Errorf("four replicas sent %d emails, want 1", n)
	}
}

// TestAPausedScheduleRunsOnceWhenItCatchesUp: a schedule due months ago runs
// once for the period it was due for, then lands on the next boundary after
// now rather than once per missed period.
func TestAPausedScheduleRunsOnceWhenItCatchesUp(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "packs_catchup")
	ctx := context.Background()
	tenant := env.NewTenant(t, "catchup")
	clk := newClock(time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC))
	svc := reportpack.New(env.DB, &evaluator{}, reportpack.Options{Now: clk.Now, Log: quiet()})
	sc := newSchedule(t, env.DB, tenant.ID, store.ReportSchedule{
		Name: "Weekly", FrameworkIDs: []string{"dpdp"}, Cadence: "weekly", Delivery: "download",
		NextRunAt: time.Date(2026, 8, 3, 2, 0, 0, 0, time.UTC),
	})
	for i := 0; i < 3; i++ {
		if err := svc.RunDue(ctx); err != nil {
			t.Fatalf("pass %d: %v", i, err)
		}
	}
	packs := packsFor(t, env.DB, tenant.ID)
	if len(packs) != 1 || packs[0].PeriodTo != date(2026, 8, 2) {
		t.Fatalf("packs = %+v, want exactly one for the week ending 2 August", packs)
	}
	got, _ := env.DB.GetReportSchedule(ctx, tenant.ID, sc.ID)
	if want := time.Date(2026, 11, 30, 2, 0, 0, 0, time.UTC); !got.NextRunAt.Equal(want) {
		t.Errorf("next run %s, want %s", got.NextRunAt, want)
	}
}

// TestDownloadDeliverySendsNothing: a "download" schedule keeps its packs and
// emails nobody.
func TestDownloadDeliverySendsNothing(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "packs_dl")
	ctx := context.Background()
	tenant := env.NewTenant(t, "dl")
	clk := newClock(time.Date(2027, 1, 1, 2, 30, 0, 0, time.UTC))
	mail := &fakeMailer{}
	svc := reportpack.New(env.DB, &evaluator{}, reportpack.Options{Mail: mail, Now: clk.Now, Log: quiet()})
	newSchedule(t, env.DB, tenant.ID, store.ReportSchedule{
		Name: "Quarterly", FrameworkIDs: []string{"iso-27001", "pci-dss", "gdpr", "hipaa"},
		Cadence: "quarterly", Delivery: "download", NextRunAt: time.Date(2027, 1, 1, 2, 0, 0, 0, time.UTC),
	})
	if err := svc.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	packs := packsFor(t, env.DB, tenant.ID)
	if len(packs) != 4 {
		t.Fatalf("got %d packs, want 4", len(packs))
	}
	if packs[0].PeriodFrom != date(2026, 10, 1) || packs[0].PeriodTo != date(2026, 12, 31) {
		t.Errorf("period %v..%v, want Q4 2026", packs[0].PeriodFrom, packs[0].PeriodTo)
	}
	if n := len(mail.messages()); n != 0 {
		t.Errorf("a download schedule sent %d emails", n)
	}
}

// TestEmailFailuresAreRecorded: a recipient the relay refuses is named on the
// packs and the schedule; the others still get theirs. With no mailer at all
// the packs are kept and the schedule says why nothing was sent.
func TestEmailFailuresAreRecorded(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "packs_fail")
	ctx := context.Background()
	tenant := env.NewTenant(t, "fail")
	clk := newClock(time.Date(2026, 12, 1, 2, 30, 0, 0, time.UTC))
	mail := &fakeMailer{failFor: map[string]bool{"gone@fail.example": true}}
	svc := reportpack.New(env.DB, &evaluator{}, reportpack.Options{Mail: mail, Now: clk.Now, Log: quiet()})
	sc := newSchedule(t, env.DB, tenant.ID, store.ReportSchedule{
		Name: "Monthly", FrameworkIDs: []string{"dpdp"}, Cadence: "monthly", Delivery: "email",
		Recipients: []string{"ok@fail.example", "gone@fail.example"},
		NextRunAt:  time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC),
	})
	if err := svc.RunDue(ctx); err == nil {
		t.Error("a partly failed delivery reported success")
	}
	packs := packsFor(t, env.DB, tenant.ID)
	if len(packs) != 1 || strings.Join(packs[0].EmailedTo, ",") != "ok@fail.example" ||
		!strings.Contains(packs[0].EmailError, "gone@fail.example") {
		t.Fatalf("packs = %+v", packs)
	}
	got, _ := env.DB.GetReportSchedule(ctx, tenant.ID, sc.ID)
	if !strings.Contains(got.LastError, "gone@fail.example") {
		t.Errorf("schedule last_error = %q", got.LastError)
	}

	// No mailer at all.
	tenant2 := env.NewTenant(t, "nomail")
	nomail := reportpack.New(env.DB, &evaluator{}, reportpack.Options{Now: clk.Now, Log: quiet()})
	sc2 := newSchedule(t, env.DB, tenant2.ID, store.ReportSchedule{
		Name: "Monthly", FrameworkIDs: []string{"dpdp"}, Cadence: "monthly", Delivery: "email",
		Recipients: []string{"ciso@nomail.example"}, NextRunAt: time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC),
	})
	_ = nomail.RunDue(ctx)
	packs2 := packsFor(t, env.DB, tenant2.ID)
	if len(packs2) != 1 || len(packs2[0].EmailedTo) != 0 || !strings.Contains(packs2[0].EmailError, "not configured") {
		t.Errorf("packs without a mailer = %+v", packs2)
	}
	got2, _ := env.DB.GetReportSchedule(ctx, tenant2.ID, sc2.ID)
	if !strings.Contains(got2.LastError, "not configured") {
		t.Errorf("schedule last_error = %q", got2.LastError)
	}

	// A mailer that cannot attach still delivers, with a link instead.
	tenant3 := env.NewTenant(t, "plain")
	plain := &plainMailer{}
	viaLink := reportpack.New(env.DB, &evaluator{}, reportpack.Options{Mail: plain, Now: clk.Now, Log: quiet()})
	newSchedule(t, env.DB, tenant3.ID, store.ReportSchedule{
		Name: "Monthly", FrameworkIDs: []string{"dpdp"}, Cadence: "monthly", Delivery: "email",
		Recipients: []string{"ciso@plain.example"}, NextRunAt: time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC),
	})
	if err := viaLink.RunDue(ctx); err != nil {
		t.Fatal(err)
	}
	if msgs := plain.messages(); len(msgs) != 1 || len(msgs[0].attachments) != 0 ||
		!strings.Contains(msgs[0].body, "ready to download") {
		t.Errorf("plain mailer messages = %+v", msgs)
	}
}

// The pack is signed over its exact file bytes. Flipping one byte must fail
// verification. This is the same check dssonectl verify-report runs.
func TestPackSignatureRejectsAFlippedByte(t *testing.T) {
	key, err := pki.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	pack := []byte("%PDF-1.4 one compliance report pack")
	sig := key.Sign(pack)
	if err := pki.Verify(key.Public, pack, sig); err != nil {
		t.Fatal(err)
	}
	pack[0] ^= 0xff
	if err := pki.Verify(key.Public, pack, sig); err == nil {
		t.Fatal("a flipped byte still verified")
	}
}
