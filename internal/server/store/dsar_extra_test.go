package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// DSAR coverage of the tables Phases 2-5 added: one test per table that the
// export finds the person's rows there and erasure reaches them, plus the
// audit-chain guarantee and the erasure record.

// dsarSubject ingests one event for a fresh identifier on a fresh device and
// returns both, with the incident it opened.
func dsarSubject(t *testing.T, tenant store.Tenant, device store.Device) (identifier, eventID string, incidentID uuid.UUID) {
	t.Helper()
	identifier = "subject-" + uuid.NewString() + "@alpha.example"
	eventID = uuid.NewString()
	result, err := testDB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: eventID, DeviceID: device.ID, OccurredAt: time.Now(),
		Channel: "browser_upload", Operation: "upload", ActorUser: identifier,
		Verdict: "block", Enforced: true, DedupeKey: "dsar-" + uuid.NewString(),
		Severity: "high", CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 70, nil })
	if err != nil {
		t.Fatalf("ingest event: %v", err)
	}
	if result.IncidentID == nil {
		t.Fatal("ingest opened no incident")
	}
	return identifier, eventID, *result.IncidentID
}

func findSubject(t *testing.T, tenantID uuid.UUID, identifier string) store.SubjectRecord {
	t.Helper()
	rec, err := testDB.FindSubjectData(context.Background(), tenantID, identifier)
	if err != nil {
		t.Fatalf("find subject data: %v", err)
	}
	return rec
}

func TestDSARCoversFalsePositiveReports(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-FP-"+uuid.NewString())
	identifier, eventID, _ := dsarSubject(t, tenant, device)
	other, otherEvent, _ := dsarSubject(t, tenant, device)

	for _, r := range []struct{ event, comment string }{
		{eventID, "this is my own customer list, I am the account owner"},
		{otherEvent, "someone else's report"},
	} {
		if _, err := testDB.CreateFalsePositiveReport(ctx, tenant.ID, device.ID, r.event, nil, r.comment, time.Now()); err != nil {
			t.Fatalf("create report: %v", err)
		}
	}

	rec := findSubject(t, tenant.ID, identifier)
	if len(rec.FalsePositiveReports) != 1 || rec.FalsePositiveReports[0].EventID != eventID ||
		rec.FalsePositiveReports[0].Comment == "" {
		t.Fatalf("false positive reports = %+v, want the subject's one report with its comment", rec.FalsePositiveReports)
	}

	counts, err := testDB.EraseSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatalf("erase: %v", err)
	}
	if counts.FalsePositiveReports != 1 {
		t.Errorf("erased %d report comments, want 1", counts.FalsePositiveReports)
	}
	reports, err := testDB.EmployeeReportsFor(ctx, tenant.ID, []store.EventKey{
		{DeviceID: device.ID, EventID: eventID}, {DeviceID: device.ID, EventID: otherEvent}})
	if err != nil {
		t.Fatal(err)
	}
	if got := reports[store.EventKey{DeviceID: device.ID, EventID: eventID}].Comment; got != "[erased]" {
		t.Errorf("subject's comment after erasure = %q, want [erased]", got)
	}
	if got := reports[store.EventKey{DeviceID: device.ID, EventID: otherEvent}].Comment; got != "someone else's report" {
		t.Errorf("another person's comment was touched: %q", got)
	}
	_ = other
}

func TestDSARCoversExceptionGrants(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-GR-"+uuid.NewString())
	identifier, _, _ := dsarSubject(t, tenant, device)
	admin := env.AdminConn(t)
	if _, err := admin.Exec(ctx, `
		insert into exception_grants (id, tenant_id, device_id, policy_id, source, code_seq, actor_user, duration, expires_at)
		values (gen_random_uuid(), $1, $2, gen_random_uuid(), 'offline_code', 1, $3, '1d', now() + interval '1 day')`,
		tenant.ID, device.ID, identifier); err != nil {
		t.Fatalf("seed grant: %v", err)
	}

	if rec := findSubject(t, tenant.ID, identifier); len(rec.ExceptionGrants) != 1 {
		t.Fatalf("exception grants = %+v, want 1", rec.ExceptionGrants)
	}
	counts, err := testDB.EraseSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatal(err)
	}
	if counts.ExceptionGrants != 1 {
		t.Errorf("erased %d grants, want 1", counts.ExceptionGrants)
	}
	if rec := findSubject(t, tenant.ID, identifier); len(rec.ExceptionGrants) != 0 {
		t.Errorf("grant still names the subject after erasure: %+v", rec.ExceptionGrants)
	}
}

func TestDSARCoversExceptionRequests(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-RQ-"+uuid.NewString())
	identifier, _, _ := dsarSubject(t, tenant, device)
	if _, err := testDB.CreateApprovalRequest(ctx, tenant.ID, device.ID,
		"dsar-rq-"+uuid.NewString(), "browser_upload", identifier, "need to send the quarterly file"); err != nil {
		t.Fatalf("create request: %v", err)
	}
	if rec := findSubject(t, tenant.ID, identifier); len(rec.ApprovalRequests) != 1 {
		t.Fatalf("exception requests = %+v, want 1", rec.ApprovalRequests)
	}
	counts, err := testDB.EraseSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatal(err)
	}
	if counts.ApprovalRequests != 1 {
		t.Errorf("erased %d requests, want 1", counts.ApprovalRequests)
	}
}

func TestDSARCoversAdaptiveEscalations(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-AE-"+uuid.NewString())
	identifier, _, _ := dsarSubject(t, tenant, device)
	other, _, _ := dsarSubject(t, tenant, device)
	policyID := uuid.New()
	for _, who := range []string{identifier, other} {
		if _, opened, err := testDB.OpenEscalation(ctx, tenant.ID,
			store.RepeatCandidate{PolicyID: policyID, ActorUser: who, Count: 3}, time.Now()); err != nil || !opened {
			t.Fatalf("open escalation: opened=%v err=%v", opened, err)
		}
	}

	rec := findSubject(t, tenant.ID, identifier)
	if len(rec.AdaptiveEscalations) != 1 || rec.AdaptiveEscalations[0].PolicyID != policyID ||
		rec.AdaptiveEscalations[0].TriggerCount != 3 {
		t.Fatalf("adaptive escalations = %+v", rec.AdaptiveEscalations)
	}
	counts, err := testDB.EraseSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatal(err)
	}
	if counts.AdaptiveEscalations != 1 {
		t.Errorf("erased %d escalations, want 1", counts.AdaptiveEscalations)
	}
	if rec := findSubject(t, tenant.ID, other); len(rec.AdaptiveEscalations) != 1 {
		t.Errorf("another person's block was lifted: %+v", rec.AdaptiveEscalations)
	}
}

func TestDSARCoversIncidentTags(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-TG-"+uuid.NewString())
	identifier, _, incidentID := dsarSubject(t, tenant, device)
	analyst, err := testDB.CreateUser(ctx, store.User{TenantID: tenant.ID,
		Email: "analyst-" + uuid.NewString() + "@alpha.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.AddIncidentTags(ctx, tenant.ID, []uuid.UUID{incidentID}, []string{"payroll", "repeat"}, analyst.ID); err != nil {
		t.Fatalf("tag: %v", err)
	}
	rec := findSubject(t, tenant.ID, identifier)
	if len(rec.IncidentTags) != 2 || rec.IncidentTags[0].IncidentID != incidentID {
		t.Fatalf("incident tags = %+v, want both tags on the subject's incident", rec.IncidentTags)
	}
	// Erasure unlinks the incident from the person; the tags then no longer
	// attach to them.
	if _, err := testDB.EraseSubjectData(ctx, tenant.ID, identifier); err != nil {
		t.Fatal(err)
	}
	if rec := findSubject(t, tenant.ID, identifier); len(rec.IncidentTags) != 0 {
		t.Errorf("tags still attributed after erasure: %+v", rec.IncidentTags)
	}
}

func TestDSARCoversPseudonymReveals(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-PR-"+uuid.NewString())
	identifier, _, incidentID := dsarSubject(t, tenant, device)
	analyst, err := testDB.CreateUser(ctx, store.User{TenantID: tenant.ID,
		Email: "analyst-" + uuid.NewString() + "@alpha.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := testDB.RevealIncidentIdentity(ctx, tenant.ID, incidentID, analyst.ID, time.Now()); err != nil {
		t.Fatalf("reveal: %v", err)
	}
	rec := findSubject(t, tenant.ID, identifier)
	if len(rec.PseudonymReveals) != 1 || rec.PseudonymReveals[0].IncidentID != incidentID ||
		rec.PseudonymReveals[0].RevealedByEmail != analyst.Email {
		t.Fatalf("pseudonym reveals = %+v", rec.PseudonymReveals)
	}
}

func TestDSARCoversTamperReports(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-TR-"+uuid.NewString())
	unrelated := enrollTestDevice(t, tenant, "DSAR-TR-other-"+uuid.NewString())
	identifier, _, _ := dsarSubject(t, tenant, device)
	for _, r := range []store.TamperReport{
		{DeviceID: device.ID, Kind: "uninstall_refused", Detail: "the running agent refused the uninstall code it was sent", OccurredAt: time.Now()},
		{DeviceID: unrelated.ID, Kind: "config_tampered", Detail: "settings edited by " + identifier, OccurredAt: time.Now()},
		{DeviceID: unrelated.ID, Kind: "service_tampered", Detail: "service stopped", OccurredAt: time.Now()},
	} {
		if _, err := testDB.InsertTamperReport(ctx, tenant.ID, r); err != nil {
			t.Fatalf("insert tamper report: %v", err)
		}
	}

	rec := findSubject(t, tenant.ID, identifier)
	if len(rec.TamperReports) != 2 {
		t.Fatalf("tamper reports = %+v, want the one from the subject's device and the one naming them", rec.TamperReports)
	}
	counts, err := testDB.EraseSubjectData(ctx, tenant.ID, identifier)
	if err != nil {
		t.Fatal(err)
	}
	if counts.TamperReports != 1 {
		t.Errorf("erased %d tamper report texts, want 1", counts.TamperReports)
	}
	reports, err := testDB.ListTamperReports(ctx, tenant.ID, &unrelated.ID, false, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reports {
		if bytes.Contains([]byte(r.Detail), []byte(identifier)) {
			t.Errorf("tamper report still names the subject: %q", r.Detail)
		}
		if r.Kind == "config_tampered" && r.Detail != "settings edited by [erased]" {
			t.Errorf("tamper detail = %q", r.Detail)
		}
	}
}

func TestDSARCoversMailCheckEvents(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	token, err := testDB.IssueMailAddinToken(ctx, tenant.ID, nil, []byte("hash-"+uuid.NewString()), "abcd")
	if err != nil {
		t.Fatalf("issue add-in token: %v", err)
	}
	laptop := enrollTestDevice(t, tenant, "DSAR-MC-"+uuid.NewString())
	identifier, _, _ := dsarSubject(t, tenant, laptop)
	if _, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: token.DeviceID, OccurredAt: time.Now(),
		Channel: "email", Operation: "send", ActorUser: identifier,
		Verdict: "warn", DedupeKey: "dsar-mail-" + uuid.NewString(), Severity: "medium",
	}, func(int) (int, json.RawMessage) { return 10, nil }); err != nil {
		t.Fatalf("ingest mail check event: %v", err)
	}

	rec := findSubject(t, tenant.ID, identifier)
	if len(rec.MailCheckEvents) != 1 || rec.MailCheckEvents[0].DeviceID != token.DeviceID {
		t.Fatalf("mail check events = %+v, want the add-in's one event", rec.MailCheckEvents)
	}
	if len(rec.Events) != 2 {
		t.Errorf("events = %d, want both the laptop's and the add-in's", len(rec.Events))
	}
	if _, err := testDB.EraseSubjectData(ctx, tenant.ID, identifier); err != nil {
		t.Fatal(err)
	}
	if rec := findSubject(t, tenant.ID, identifier); len(rec.MailCheckEvents) != 0 {
		t.Errorf("mail check events still name the subject after erasure")
	}
}

// TestDSARErasureKeepsTheAuditChainAndRecordsItself: erasure never rewrites
// the audit log, so the chain verifies afterwards; what it did is recorded
// under the identifier's hash, never the identifier, and a later export of
// the same identifier says it was erased.
func TestDSARErasureKeepsTheAuditChainAndRecordsItself(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "DSAR-AU-"+uuid.NewString())
	identifier, _, _ := dsarSubject(t, tenant, device)
	for _, action := range []string{"session.create", "policy.update", "session.create"} {
		if _, err := testDB.AppendAudit(ctx, store.AuditEntry{TenantID: tenant.ID, ActorEmail: identifier, Action: action}); err != nil {
			t.Fatal(err)
		}
	}
	before, err := testDB.VerifyAuditChain(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("chain before erasure: %v", err)
	}

	admin, err := testDB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "dpo-" + uuid.NewString() + "@alpha.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, identifier, &admin.ID)
	if err != nil {
		t.Fatalf("erase: %v", err)
	}
	if counts.Events != 1 || counts.Incidents != 1 {
		t.Errorf("counts = %+v", counts)
	}

	after, err := testDB.VerifyAuditChain(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("the audit chain no longer verifies after erasure: %v", err)
	}
	if after != before {
		t.Errorf("verified %d rows after erasure, %d before: erasure must neither add nor drop audit rows", after, before)
	}

	conn := env.AdminConn(t)
	var stored []byte
	var raw []byte
	var erasedBy uuid.UUID
	if err := conn.QueryRow(ctx, `select subject_hash, counts, erased_by from dsar_erasures where tenant_id = $1`,
		tenant.ID).Scan(&stored, &raw, &erasedBy); err != nil {
		t.Fatalf("no erasure record: %v", err)
	}
	if !bytes.Equal(stored, store.SubjectHash(tenant.ID, identifier)) || erasedBy != admin.ID {
		t.Error("erasure record does not carry the identifier's hash and who erased")
	}
	if bytes.Contains(raw, []byte(identifier)) {
		t.Error("the erasure record contains the erased identifier")
	}

	rec := findSubject(t, tenant.ID, identifier)
	if len(rec.Erasures) != 1 || rec.Erasures[0].Counts["events"] != 1 {
		t.Errorf("a later export does not show the earlier erasure: %+v", rec.Erasures)
	}
	if !bytes.Equal(store.SubjectHash(tenant.ID, "  "+identifier), store.SubjectHash(tenant.ID, identifier)) {
		t.Error("SubjectHash is sensitive to surrounding space")
	}
	other := newTenant(t, "beta")
	if bytes.Equal(store.SubjectHash(other.ID, identifier), store.SubjectHash(tenant.ID, identifier)) {
		t.Error("SubjectHash is the same in two tenants")
	}
}
