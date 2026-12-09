package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func ingestLabelled(t *testing.T, tenant store.Tenant, device store.Device, path, label, source string, at time.Time,
	pctx []byte) uuid.UUID {
	t.Helper()
	res, err := testDB.IngestEvent(context.Background(), tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID, OccurredAt: at.Truncate(time.Microsecond),
		Channel: "usb", Operation: "create", ObjectPath: path, ObjectSHA256: "ab12",
		Label: label, LabelSource: source, Verdict: "log", DedupeKey: uuid.NewString(),
		PolicyContext: pctx,
	}, nil)
	if err != nil {
		t.Fatalf("ingest: %v", err)
	}
	return res.EventUUID
}

func TestLabelHistoryFollowsEvents(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "label-history")
	device := dataFlowDevice(t, tenant, "lh")
	now := time.Now().UTC()
	path := `C:\plans\q3.docx`

	// The everyday default is not worth a row.
	ingestLabelled(t, tenant, device, path, "INTERNAL", "content", now.Add(-3*time.Hour), nil)
	if h, _ := testDB.LabelHistory(ctx, tenant.ID, store.LabelHistoryFilter{Path: path}); len(h) != 0 {
		t.Fatalf("default label recorded: %+v", h)
	}
	ingestLabelled(t, tenant, device, path, "CONFIDENTIAL", "floor", now.Add(-2*time.Hour), nil)
	ingestLabelled(t, tenant, device, path, "CONFIDENTIAL", "floor", now.Add(-90*time.Minute), nil) // no change
	ingestLabelled(t, tenant, device, path, "RESTRICTED", "rule", now.Add(-time.Hour), nil)
	// A late, older event cannot roll the label back.
	ingestLabelled(t, tenant, device, path, "INTERNAL", "content", now.Add(-150*time.Minute), nil)

	h, err := testDB.LabelHistory(ctx, tenant.ID, store.LabelHistoryFilter{DeviceID: &device.ID, Path: path})
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 2 || h[0].ToLabel != "RESTRICTED" || h[0].FromLabel != "CONFIDENTIAL" || h[0].Source != "rule" ||
		h[1].ToLabel != "CONFIDENTIAL" || h[1].FromLabel != "" {
		t.Fatalf("history %+v", h)
	}
	cur, found, err := testDB.FileLabelAt(ctx, tenant.ID, device.ID, path)
	if err != nil || !found || cur.Label != "RESTRICTED" {
		t.Fatalf("current %+v %v %v", cur, found, err)
	}

	// A label set by hand, with a review date already passed: flagged.
	due := now.Add(-time.Minute)
	if err := testDB.RecordManualLabel(ctx, tenant.ID, store.ManualLabel{
		DeviceID: device.ID, Path: path, FromLabel: "RESTRICTED", Label: "CONFIDENTIAL",
		Justification: "contract signed, no longer restricted", ReviewDueAt: &due,
		ActorEmail: "admin@example.test",
	}, now); err != nil {
		t.Fatal(err)
	}
	reviews, err := testDB.LabelReviews(ctx, tenant.ID, true, 10)
	if err != nil || len(reviews) != 1 || !reviews[0].Expired || reviews[0].Source != "manual" {
		t.Fatalf("reviews %+v %v", reviews, err)
	}
	next := now.Add(90 * 24 * time.Hour)
	if _, err := testDB.ReviewFileLabel(ctx, tenant.ID, reviews[0].ID, &next, uuid.Nil, "admin@example.test",
		"still confidential", now); err != nil {
		t.Fatal(err)
	}
	if r, _ := testDB.LabelReviews(ctx, tenant.ID, true, 10); len(r) != 0 {
		t.Errorf("reviewed label still expired: %+v", r)
	}
	h, _ = testDB.LabelHistory(ctx, tenant.ID, store.LabelHistoryFilter{SHA256: ""})
	if len(h) != 4 || h[0].Source != "review" || h[1].Source != "manual" || h[1].Justification == "" {
		t.Fatalf("history after manual change and review: %+v", h)
	}

	// Another tenant sees none of it.
	other := newTenant(t, "label-history-other")
	if h, _ := testDB.LabelHistory(ctx, other.ID, store.LabelHistoryFilter{}); len(h) != 0 {
		t.Errorf("history crossed tenants")
	}
}

func TestReplayRestoresEventContext(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "replay-context")
	device := dataFlowDevice(t, tenant, "rc")
	off := false
	offset := 330
	raw, _ := json.Marshal(protocol.EventContext{UTCOffsetMinutes: &offset, CorporateNetwork: &off,
		Site: "Pune", Country: "IN", UserRisk: "high", Compliance: map[string]bool{"os_patched": false}})
	ingestLabelled(t, tenant, device, "/tmp/a.txt", "RESTRICTED", "content", time.Now().UTC().Add(-time.Minute), raw)
	ingestLabelled(t, tenant, device, "/tmp/b.txt", "RESTRICTED", "content", time.Now().UTC().Add(-2*time.Minute), nil)

	events, err := testDB.ReplayEvents(ctx, tenant.ID, time.Now().Add(-time.Hour), 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("replay %d %v", len(events), err)
	}
	with, without := events[0].Input, events[1].Input
	if with.CorporateNetwork == nil || *with.CorporateNetwork || with.Site != "Pune" || with.UserRisk != "high" ||
		with.Compliance["os_patched"] || with.LocalZone == nil {
		t.Errorf("context not restored: %+v", with)
	}
	if without.CorporateNetwork != nil || without.UserRisk != "" || without.LocalZone != nil {
		t.Errorf("context invented for an older event: %+v", without)
	}
	b := &policy.Bundle{Policies: []policy.Policy{{ID: "p", Enabled: true,
		Match:  policy.Condition{Network: &policy.NetworkSel{Corporate: &off}},
		Action: policy.Action{Verdict: policy.Block}}}}
	if policy.Evaluate(b, with).Verdict != policy.Block || policy.Evaluate(b, without).Verdict == policy.Block {
		t.Error("replay verdicts disagree with the endpoint's")
	}
}

func TestPolicyContextSettingsAndDeviceContext(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "policy-context")
	device := dataFlowDevice(t, tenant, "pc")

	s, err := testDB.PolicyContextSettings(ctx, tenant.ID)
	if err != nil || s.Configured || s.BusinessHours() != nil || s.CorporateNetwork() != nil || s.PatchMaxAgeDays != 30 {
		t.Fatalf("defaults %+v %v", s, err)
	}
	if err := testDB.SetPolicyContextSettings(ctx, tenant.ID, store.PolicyContextSettings{
		BusinessDays: []string{"mon", "fri"}, BusinessStart: "09:00", BusinessEnd: "17:30",
		CorporateSubnets: []policy.CorporateSubnet{{CIDR: "10.0.0.0/8", Site: "HQ", Country: "IN"}},
		Sites:            []store.SiteCountry{{Name: "HQ", Country: "IN"}},
		PatchMaxAgeDays:  14,
	}, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	s, _ = testDB.PolicyContextSettings(ctx, tenant.ID)
	if !s.Configured || s.BusinessHours() == nil || s.CorporateNetwork().Subnets[0].Site != "HQ" ||
		s.CountryOf("hq") != "IN" || s.PatchMaxAgeDays != 14 {
		t.Fatalf("round trip %+v", s)
	}

	// A user with a high-risk incident on this device.
	_, err = testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID, OccurredAt: time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond),
		Channel: "usb", Operation: "create", ActorUser: `CORP\jdoe`, Label: "RESTRICTED", Verdict: "block",
		DedupeKey: uuid.NewString(), CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 85, nil })
	if err != nil {
		t.Fatal(err)
	}
	dc, err := testDB.DeviceContext(ctx, tenant.ID, device.ID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !dc.RiskKnown || dc.UserRisk[`CORP\jdoe`] == "" || dc.UserRisk[`CORP\jdoe`] == "low" {
		t.Errorf("risk %+v", dc.UserRisk)
	}
	// Facts the server does not have are left out, not guessed.
	if _, ok := dc.Compliance["os_patched"]; ok {
		t.Errorf("os_patched invented for a device Patcher does not manage: %+v", dc.Compliance)
	}
	if _, ok := dc.Compliance["disk_encryption"]; ok {
		t.Errorf("disk_encryption invented with no device facts: %+v", dc.Compliance)
	}
}

func TestClassificationRulesAndSettings(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "classification-rules")
	r, err := testDB.SaveClassificationRule(ctx, tenant.ID, store.ClassificationRule{
		Name: "CAD drawings", Label: "RESTRICTED", Processes: []string{"acad.exe"}, Enabled: true}, uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.SaveClassificationRule(ctx, tenant.ID, store.ClassificationRule{
		Name: "CAD drawings", Label: "PUBLIC", Users: []string{"x"}}, uuid.Nil); err != store.ErrClassificationRuleNameTaken {
		t.Errorf("duplicate name: %v", err)
	}
	r.Label = "HIGHLY_RESTRICTED"
	if _, err := testDB.SaveClassificationRule(ctx, tenant.ID, r, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	list, _ := testDB.ListClassificationRules(ctx, tenant.ID)
	if len(list) != 1 || list[0].Label != "HIGHLY_RESTRICTED" || list[0].Policy().Processes[0] != "acad.exe" {
		t.Fatalf("list %+v", list)
	}
	days := 180
	if err := testDB.SetClassificationSettings(ctx, tenant.ID, store.ClassificationSettings{
		LabelInheritance: true, ReviewDays: &days}, uuid.Nil); err != nil {
		t.Fatal(err)
	}
	cs, _ := testDB.ClassificationSettings(ctx, tenant.ID)
	if !cs.LabelInheritance || cs.ReviewDays == nil || *cs.ReviewDays != 180 {
		t.Fatalf("settings %+v", cs)
	}
	if err := testDB.DeleteClassificationRule(ctx, tenant.ID, r.ID); err != nil {
		t.Fatal(err)
	}
	if err := testDB.DeleteClassificationRule(ctx, tenant.ID, r.ID); err != store.ErrClassificationRuleNotFound {
		t.Errorf("second delete: %v", err)
	}
}
