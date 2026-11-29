package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The triage inbox store (0103): tags, the waiting status, false-positive
// detail, bulk actions, the subject's manager, trusted activity and the
// tuning reads.

type inboxEvent struct {
	policy      *uuid.UUID
	host        string
	kind        string
	matches     string
	verdict     string
	declined    bool
	justify     string
	dedupe      string
	noIncident  bool
	occurredAgo time.Duration
}

func ingestInbox(t *testing.T, tenant store.Tenant, device store.Device, e inboxEvent) store.IngestResult {
	t.Helper()
	if e.verdict == "" {
		e.verdict = "block"
	}
	if e.dedupe == "" {
		e.dedupe = "inbox-" + uuid.NewString()
	}
	if e.matches == "" {
		e.matches = `{}`
	}
	kind := e.kind
	if kind == "" && e.host != "" {
		kind = "external"
	}
	res, err := testDB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID,
		OccurredAt: time.Now().Add(-e.occurredAgo).Truncate(time.Microsecond),
		Channel:    "browser_upload", Operation: "upload",
		ActorUser:         "priya@alpha.example",
		DestinationKind:   kind,
		DestinationDetail: e.host,
		Matches:           json.RawMessage(e.matches),
		Verdict:           e.verdict, Enforced: e.verdict == "block",
		PolicyID:       e.policy,
		Justification:  e.justify,
		Declined:       e.declined,
		DedupeKey:      e.dedupe,
		Severity:       "high",
		CreateIncident: !e.noIncident,
	}, func(int) (int, json.RawMessage) { return 70, nil })
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	return res
}

func inboxPolicy(t *testing.T, tenant store.Tenant, name string) uuid.UUID {
	t.Helper()
	p, err := testDB.CreatePolicy(context.Background(), store.Policy{TenantID: tenant.ID, Name: name, Enabled: true})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	return p.ID
}

func inboxUser(t *testing.T, tenant store.Tenant, email, role string) store.User {
	t.Helper()
	u, err := testDB.CreateUser(context.Background(), store.User{TenantID: tenant.ID, Email: email, Role: role})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

func TestIncidentTagsAddRemoveAndStayInTheirTenant(t *testing.T) {
	ctx := context.Background()
	a, b := newTenant(t, "alpha"), newTenant(t, "beta")
	da, db := enrollTestDevice(t, a, "TAG-A"), enrollTestDevice(t, b, "TAG-B")
	admin := inboxUser(t, a, "tagger@alpha.example", "admin")
	incA := *ingestInbox(t, a, da, inboxEvent{}).IncidentID
	incB := *ingestInbox(t, b, db, inboxEvent{}).IncidentID

	found, err := testDB.AddIncidentTags(ctx, a.ID, []uuid.UUID{incA, incB}, []string{"vip", "payroll"}, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0] != incA {
		t.Fatalf("found = %v, want only tenant A's incident", found)
	}
	if got := incidentByIDIn(t, testDB, a, incA).Tags; !slices.Equal(got, []string{"payroll", "vip"}) {
		t.Fatalf("tags = %v, want sorted [payroll vip]", got)
	}
	if got := incidentByIDIn(t, testDB, b, incB).Tags; len(got) != 0 {
		t.Fatalf("tenant B's incident was tagged through tenant A: %v", got)
	}

	// Adding again is a no-op; removing takes it off.
	if _, err := testDB.AddIncidentTags(ctx, a.ID, []uuid.UUID{incA}, []string{"vip"}, admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.RemoveIncidentTags(ctx, a.ID, []uuid.UUID{incA}, []string{"vip"}); err != nil {
		t.Fatal(err)
	}
	if got := incidentByIDIn(t, testDB, a, incA).Tags; !slices.Equal(got, []string{"payroll"}) {
		t.Fatalf("tags after removal = %v", got)
	}

	// The cap holds.
	many := make([]string, 0, store.MaxTagsPerIncident+5)
	for i := range store.MaxTagsPerIncident + 5 {
		many = append(many, "t"+uuid.NewString()[:6]+string(rune('a'+i%26)))
	}
	if _, err := testDB.AddIncidentTags(ctx, a.ID, []uuid.UUID{incA}, many, admin.ID); err != nil {
		t.Fatal(err)
	}
	if got := len(incidentByIDIn(t, testDB, a, incA).Tags); got != store.MaxTagsPerIncident {
		t.Fatalf("an incident holds %d tags, want the cap %d", got, store.MaxTagsPerIncident)
	}
}

func TestWaitingStatusCountsAndFalsePositiveDetail(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "WAIT-1")
	analyst := inboxUser(t, tenant, "an@alpha.example", "analyst")
	dedupe := "wait-" + uuid.NewString()
	inc := *ingestInbox(t, tenant, device, inboxEvent{dedupe: dedupe}).IncidentID
	other := *ingestInbox(t, tenant, device, inboxEvent{}).IncidentID

	if err := testDB.SetIncidentStatus(ctx, tenant.ID, inc, "waiting"); err != nil {
		t.Fatalf("set waiting: %v", err)
	}
	counts, err := testDB.IncidentStatusCounts(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if counts["waiting"] != 1 || counts["new"] != 1 || counts["resolved"] != 0 {
		t.Fatalf("counts = %v", counts)
	}
	waiting, err := testDB.ListIncidents(ctx, tenant.ID, "waiting", 0)
	if err != nil || len(waiting) != 1 || waiting[0].ID != inc {
		t.Fatalf("waiting list = %v, %v", waiting, err)
	}

	// A false positive keeps what misfired; a true positive drops it.
	if err := testDB.ResolveIncidentAs(ctx, tenant.ID, inc, store.Resolution{
		Resolution: "false_positive", FPDetector: "aadhaar", FPCause: "detector",
	}, analyst.ID); err != nil {
		t.Fatal(err)
	}
	got := incidentByIDIn(t, testDB, tenant, inc)
	if got.FPDetector != "aadhaar" || got.FPCause != "detector" || got.Status != "resolved" {
		t.Fatalf("resolved = %+v", got)
	}
	if err := testDB.ResolveIncidentAs(ctx, tenant.ID, other, store.Resolution{
		Resolution: "true_positive", FPDetector: "aadhaar", FPCause: "detector",
	}, analyst.ID); err != nil {
		t.Fatal(err)
	}
	if got := incidentByIDIn(t, testDB, tenant, other); got.FPDetector != "" || got.FPCause != "" {
		t.Fatalf("a true positive kept false-positive detail: %+v", got)
	}

	// The incident reopening clears the detail with the resolution: the
	// schema would refuse it otherwise.
	res := ingestInbox(t, tenant, device, inboxEvent{dedupe: dedupe})
	if !res.Reopened {
		t.Fatal("the event did not reopen the incident")
	}
	if got := incidentByIDIn(t, testDB, tenant, inc); got.FPDetector != "" || got.FPCause != "" || got.Resolution != nil {
		t.Fatalf("reopened incident kept its verdict: %+v", got)
	}
}

func TestBulkAssignAndResolveSkipWhatTheyShould(t *testing.T) {
	ctx := context.Background()
	tenant, foreign := newTenant(t, "alpha"), newTenant(t, "beta")
	device := enrollTestDevice(t, tenant, "BULK-1")
	analyst := inboxUser(t, tenant, "bulk@alpha.example", "analyst")
	ids := []uuid.UUID{
		*ingestInbox(t, tenant, device, inboxEvent{}).IncidentID,
		*ingestInbox(t, tenant, device, inboxEvent{}).IncidentID,
		*ingestInbox(t, tenant, device, inboxEvent{}).IncidentID,
	}
	foreignInc := *ingestInbox(t, foreign, enrollTestDevice(t, foreign, "BULK-F"), inboxEvent{}).IncidentID

	changed, err := testDB.BulkAssignIncidents(ctx, tenant.ID, append(slices.Clone(ids), foreignInc), &analyst.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 3 {
		t.Fatalf("assigned %d, want 3 (the foreign one is invisible)", len(changed))
	}
	for _, id := range ids {
		if got := incidentByIDIn(t, testDB, tenant, id); got.Status != "investigating" || got.AssignedTo == nil {
			t.Fatalf("assigned incident = %+v, want investigating and owned", got)
		}
	}

	if err := testDB.ResolveIncident(ctx, tenant.ID, ids[0], "true_positive", analyst.ID); err != nil {
		t.Fatal(err)
	}
	changed, err = testDB.BulkResolveIncidents(ctx, tenant.ID, ids,
		store.Resolution{Resolution: "false_positive", FPCause: "destination"}, analyst.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 2 || slices.Contains(changed, ids[0]) {
		t.Fatalf("resolved %v, want the two still open", changed)
	}
	if got := incidentByIDIn(t, testDB, tenant, ids[0]); *got.Resolution != "true_positive" {
		t.Fatalf("an already-resolved incident was re-resolved: %v", *got.Resolution)
	}
	if got := incidentByIDIn(t, testDB, tenant, ids[1]); got.FPCause != "destination" {
		t.Fatalf("bulk false positive lost its cause: %+v", got)
	}
}

func TestManagerForSubject(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	priya := inboxUser(t, tenant, "priya@alpha.example", "analyst")
	if _, err := testDB.SetUserManager(ctx, tenant.ID, priya.ID, "boss@alpha.example"); err != nil {
		t.Fatal(err)
	}
	inboxUser(t, tenant, "ravi@alpha.example", "analyst")
	inboxUser(t, tenant, "dup@alpha.example", "analyst")
	inboxUser(t, tenant, "dup@other.example", "analyst")

	for _, ref := range []string{"priya@alpha.example", "PRIYA@ALPHA.EXAMPLE", `CORP\priya`, "priya"} {
		m, err := testDB.ManagerForSubject(ctx, tenant.ID, ref)
		if err != nil || m.ManagerEmail != "boss@alpha.example" || m.SubjectEmail != "priya@alpha.example" {
			t.Errorf("%q: %+v %v", ref, m, err)
		}
	}
	if _, err := testDB.ManagerForSubject(ctx, tenant.ID, "ravi@alpha.example"); !errors.Is(err, store.ErrNoManager) {
		t.Errorf("no manager recorded: err = %v, want ErrNoManager", err)
	}
	for _, ref := range []string{"", "nobody@alpha.example", `CORP\dup`} {
		if _, err := testDB.ManagerForSubject(ctx, tenant.ID, ref); !errors.Is(err, store.ErrSubjectUnknown) {
			t.Errorf("%q: err = %v, want ErrSubjectUnknown (ambiguous or absent)", ref, err)
		}
	}

	// Re-sending the same manager is not a change.
	if changed, err := testDB.SetUserManager(ctx, tenant.ID, priya.ID, "boss@alpha.example"); err != nil || changed {
		t.Errorf("same manager again: changed=%v err=%v", changed, err)
	}
	// An id resolves to that account's address; an unknown id to nothing.
	if got, _ := testDB.ResolveManagerRef(ctx, tenant.ID, priya.ID.String()); got != "priya@alpha.example" {
		t.Errorf("resolve id = %q", got)
	}
	if got, _ := testDB.ResolveManagerRef(ctx, tenant.ID, uuid.NewString()); got != "" {
		t.Errorf("resolve unknown id = %q, want empty", got)
	}
	if got, _ := testDB.ResolveManagerRef(ctx, tenant.ID, "00u1abc"); got != "" {
		t.Errorf("resolve foreign id = %q, want empty", got)
	}
}

func TestTrustedActivityKeepsEventsOutOfTheQueue(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "TRUST-1")
	admin := inboxUser(t, tenant, "trust@alpha.example", "admin")
	pol, other := inboxPolicy(t, tenant, "Uploads"), inboxPolicy(t, tenant, "Other uploads")

	entry, err := testDB.CreateTrustedActivity(ctx, tenant.ID,
		store.TrustedActivity{Destination: "*.partner.example", PolicyID: &pol}, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.CreateTrustedActivity(ctx, tenant.ID,
		store.TrustedActivity{Destination: "*.partner.example", PolicyID: &pol}, admin.ID); !errors.Is(err, store.ErrTrustedExists) {
		t.Fatalf("duplicate live entry: err = %v, want ErrTrustedExists", err)
	}

	// Kept: stored, no incident, counted.
	res := ingestInbox(t, tenant, device, inboxEvent{policy: &pol, host: "files.partner.example"})
	if !res.Accepted || res.IncidentID != nil || res.TrustedActivityID == nil || *res.TrustedActivityID != entry.ID {
		t.Fatalf("trusted event = %+v, want accepted, no incident, kept by the entry", res)
	}
	events, err := testDB.ListEvents(ctx, tenant.ID, store.EventFilter{})
	if err != nil || len(events) != 1 || events[0].IncidentID != nil {
		t.Fatalf("the event was not recorded as it should be: %v %v", events, err)
	}

	// Another policy, another host, a serial: not covered.
	for _, e := range []inboxEvent{
		{policy: &other, host: "files.partner.example"},
		{policy: &pol, host: "partner.example.evil.example"},
		{policy: &pol, host: "4C530001", kind: "removable"},
	} {
		if r := ingestInbox(t, tenant, device, e); r.IncidentID == nil {
			t.Errorf("%+v was kept out of the queue; it should not be", e)
		}
	}

	// A group entry follows the group's host patterns.
	if _, err := testDB.CreateDestinationGroup(ctx, store.DestinationGroup{
		TenantID: tenant.ID, Slug: "sanctioned", Name: "Sanctioned", Domains: []string{"*.drive.example"}, AccountKind: "corporate",
	}); err != nil {
		t.Fatal(err)
	}
	group, err := testDB.CreateTrustedActivity(ctx, tenant.ID, store.TrustedActivity{DestinationGroup: "sanctioned"}, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r := ingestInbox(t, tenant, device, inboxEvent{policy: &other, host: "docs.drive.example"}); r.IncidentID != nil {
		t.Fatal("an event to a trusted group's host opened an incident")
	}

	// Only the one event it covered was counted.
	got, err := testDB.GetTrustedActivity(ctx, tenant.ID, entry.ID)
	if err != nil || got.EventsKept != 1 || got.LastKeptAt == nil {
		t.Fatalf("entry = %+v %v, want one event kept", got, err)
	}

	// Removing it is reversible: events open incidents again, and restoring
	// it brings it back with its count.
	if err := testDB.RemoveTrustedActivity(ctx, tenant.ID, entry.ID, admin.ID); err != nil {
		t.Fatal(err)
	}
	if r := ingestInbox(t, tenant, device, inboxEvent{policy: &pol, host: "files.partner.example"}); r.IncidentID == nil {
		t.Fatal("a removed entry still kept an event out")
	}
	live, _ := testDB.ListTrustedActivity(ctx, tenant.ID, false)
	all, _ := testDB.ListTrustedActivity(ctx, tenant.ID, true)
	if len(live) != 1 || live[0].ID != group.ID || len(all) != 2 {
		t.Fatalf("live=%v all=%v", live, all)
	}
	if err := testDB.RestoreTrustedActivity(ctx, tenant.ID, entry.ID); err != nil {
		t.Fatal(err)
	}
	if err := testDB.RestoreTrustedActivity(ctx, tenant.ID, entry.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("restoring a live entry: err = %v", err)
	}
	if r := ingestInbox(t, tenant, device, inboxEvent{policy: &pol, host: "files.partner.example"}); r.IncidentID != nil {
		t.Fatal("a restored entry did not keep the event out")
	}
	if got, _ := testDB.GetTrustedActivity(ctx, tenant.ID, entry.ID); got.EventsKept != 2 {
		t.Fatalf("restored entry count = %d, want 2", got.EventsKept)
	}

	// Another tenant sees none of it.
	if rows, _ := testDB.ListTrustedActivity(ctx, newTenant(t, "beta").ID, true); len(rows) != 0 {
		t.Fatalf("another tenant sees %d entries", len(rows))
	}
}

func TestTuningReads(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "TUNE-1")
	analyst := inboxUser(t, tenant, "tune@alpha.example", "analyst")
	pol := inboxPolicy(t, tenant, "Aadhaar uploads")

	fp := *ingestInbox(t, tenant, device, inboxEvent{policy: &pol, host: "Share.Example",
		matches: `{"aadhaar": {"count": 1, "confidence": 0.6}}`}).IncidentID
	tp := *ingestInbox(t, tenant, device, inboxEvent{policy: &pol, host: "mail.example",
		matches: `{"aadhaar": {"count": 9, "confidence": 0.95}}`}).IncidentID
	open := *ingestInbox(t, tenant, device, inboxEvent{policy: &pol}).IncidentID
	_ = open
	if err := testDB.ResolveIncidentAs(ctx, tenant.ID, fp, store.Resolution{Resolution: "false_positive", FPDetector: "aadhaar"}, analyst.ID); err != nil {
		t.Fatal(err)
	}
	if err := testDB.ResolveIncident(ctx, tenant.ID, tp, "true_positive", analyst.ID); err != nil {
		t.Fatal(err)
	}

	resolved, err := testDB.ResolvedIncidentsSince(ctx, tenant.ID, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(resolved) != 2 {
		t.Fatalf("resolved = %d, want 2 (the open one is not a verdict)", len(resolved))
	}
	byID := map[uuid.UUID]store.ResolvedIncident{}
	for _, r := range resolved {
		byID[r.ID] = r
	}
	if r := byID[fp]; r.FPDetector != "aadhaar" || r.Detectors["aadhaar"].MaxCount != 1 ||
		!slices.Equal(r.Hosts, []string{"share.example"}) {
		t.Fatalf("false positive read = %+v", r)
	}
	if r := byID[tp]; r.Detectors["aadhaar"].MinConfidence != 0.95 {
		t.Fatalf("true positive read = %+v", r)
	}

	// Warning responses: from events, counts only.
	warn := inboxPolicy(t, tenant, "Personal mail")
	for _, e := range []inboxEvent{
		{verdict: "justify", justify: "Client asked for it"},
		{verdict: "justify", justify: "client asked for it "},
		{verdict: "justify", justify: "month-end close"},
		{verdict: "justify", declined: true},
		{verdict: "warn"},
		{verdict: "warn", occurredAgo: 40 * 24 * time.Hour},
	} {
		e.policy, e.noIncident = &warn, true
		ingestInbox(t, tenant, device, e)
	}
	responses, reasons, err := testDB.WarningResponses(ctx, tenant.ID, time.Now().Add(-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.WarningResponse{}
	for _, r := range responses {
		got[r.Verdict] = r
	}
	if j := got["justify"]; j.Prompts != 4 || j.Proceeded != 3 || j.Cancelled != 1 || j.Justified != 3 {
		t.Fatalf("justify = %+v", j)
	}
	if w := got["warn"]; w.Prompts != 1 || w.Proceeded != 1 {
		t.Fatalf("warn = %+v (the 40-day-old one is outside the window)", w)
	}
	if len(reasons) != 2 || reasons[0].Reason != "client asked for it" || reasons[0].Count != 2 {
		t.Fatalf("reasons = %+v", reasons)
	}
}

// A stale tab: a status change or resolve that names the status it last saw
// is refused once someone else has moved the incident, and the verdict the
// other person recorded survives.
func TestIncidentWritesHonourTheirPrecondition(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "alpha")
	device := enrollTestDevice(t, tenant, "STALE-1")
	analyst := inboxUser(t, tenant, "stale@alpha.example", "analyst")
	inc := *ingestInbox(t, tenant, device, inboxEvent{}).IncidentID

	if err := testDB.SetIncidentStatus(ctx, tenant.ID, inc, "investigating"); err != nil {
		t.Fatal(err)
	}
	// Tab A resolves it, having seen it investigating.
	if err := testDB.ResolveIncidentAs(ctx, tenant.ID, inc, store.Resolution{
		Resolution: "false_positive", FPDetector: "aadhaar", FPCause: "detector",
		Expect: store.IncidentPrecondition{Status: "investigating"},
	}, analyst.ID); err != nil {
		t.Fatalf("resolve with a holding precondition: %v", err)
	}

	// Tab B still shows investigating and asks for waiting.
	err := testDB.SetIncidentStatusIf(ctx, tenant.ID, inc, "waiting", store.IncidentPrecondition{Status: "investigating"})
	var changed *store.ErrIncidentChanged
	if !errors.As(err, &changed) || changed.Status != "resolved" {
		t.Fatalf("stale status change = %v, want ErrIncidentChanged(resolved)", err)
	}
	got := incidentByIDIn(t, testDB, tenant, inc)
	if got.Status != "resolved" || got.Resolution == nil || *got.Resolution != "false_positive" ||
		got.FPDetector != "aadhaar" || got.ResolvedBy == nil {
		t.Fatalf("the stale write touched the resolved incident: %+v", got)
	}

	// A stale resolve cannot overwrite the verdict either.
	err = testDB.ResolveIncidentAs(ctx, tenant.ID, inc, store.Resolution{
		Resolution: "true_positive", Expect: store.IncidentPrecondition{Status: "investigating"},
	}, analyst.ID)
	if !errors.As(err, &changed) {
		t.Fatalf("stale resolve = %v, want ErrIncidentChanged", err)
	}
	if got := incidentByIDIn(t, testDB, tenant, inc); *got.Resolution != "false_positive" {
		t.Fatalf("stale resolve overwrote the verdict: %+v", got)
	}

	// Reopen with the right expectation works.
	if err := testDB.SetIncidentStatusIf(ctx, tenant.ID, inc, "investigating", store.IncidentPrecondition{Status: "resolved"}); err != nil {
		t.Fatalf("reopen with a holding precondition: %v", err)
	}

	// The owner check: expecting it unassigned fails once someone owns it.
	if err := testDB.AssignIncident(ctx, tenant.ID, inc, &analyst.ID); err != nil {
		t.Fatal(err)
	}
	me := inboxUser(t, tenant, "me@alpha.example", "analyst")
	err = testDB.AssignIncidentIf(ctx, tenant.ID, inc, &me.ID, store.IncidentPrecondition{CheckOwner: true})
	if !errors.As(err, &changed) || changed.AssignedTo == nil || *changed.AssignedTo != analyst.ID {
		t.Fatalf("stale take-over = %v, want ErrIncidentChanged naming the owner", err)
	}
	if err := testDB.AssignIncidentIf(ctx, tenant.ID, inc, &me.ID,
		store.IncidentPrecondition{CheckOwner: true, Owner: &analyst.ID}); err != nil {
		t.Fatalf("take-over with a holding precondition: %v", err)
	}

	// No incident at all is still "not found", precondition or not.
	if err := testDB.SetIncidentStatusIf(ctx, tenant.ID, uuid.New(), "waiting",
		store.IncidentPrecondition{Status: "new"}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing incident = %v, want ErrNoRows", err)
	}
}
