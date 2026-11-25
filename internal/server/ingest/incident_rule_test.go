package ingest_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// A policy's "Open an incident" choice (action.create_incident) decides
// whether its matches open incidents -- for bundles published after the
// cutover, for the policy that actually decided, and only when it enforces.
// Everything else keeps the verdict rule.

func (h *harness) bundles(t *testing.T) *bundle.Service {
	t.Helper()
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	sealer, err := pki.NewAESSealer(kek)
	if err != nil {
		t.Fatal(err)
	}
	return bundle.New(h.env.DB, sealer, time.Now)
}

// addPolicy creates an enabled policy whose current version has the given
// verdict and create_incident.
func (h *harness) addPolicy(t *testing.T, name string, verdict policy.Verdict, createIncident bool) store.Policy {
	t.Helper()
	ctx := context.Background()
	p, err := h.env.DB.CreatePolicy(ctx, store.Policy{
		TenantID: h.tenant.ID, Name: name, Enabled: true, Severity: "high", EvalOrder: 100,
	})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	h.setVersion(t, p, verdict, createIncident)
	return p
}

func (h *harness) setVersion(t *testing.T, p store.Policy, verdict policy.Verdict, createIncident bool) {
	t.Helper()
	doc := policy.PolicyDocument{
		Match:  policy.Condition{Channel: []policy.Channel{policy.USB}},
		Action: policy.Action{Verdict: verdict, CreateIncident: createIncident},
	}
	if _, err := h.env.DB.PublishVersion(context.Background(), h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatalf("publish version: %v", err)
	}
}

func publishBundle(t *testing.T, h *harness, svc *bundle.Service) store.Bundle {
	t.Helper()
	b, err := svc.Publish(context.Background(), h.tenant.ID, nil, nil)
	if err != nil {
		t.Fatalf("publish bundle: %v", err)
	}
	if !b.HonoursCreateIncident {
		t.Fatal("a publish did not carry the cutover marker")
	}
	return b
}

// insertPreCutoverBundle stores a bundle the way one published before
// migration 0124 looks: a manifest carrying the policy's rule as it was then,
// and no cutover marker.
func (h *harness) insertPreCutoverBundle(t *testing.T, svc *bundle.Service, rules ...policy.Policy) store.Bundle {
	t.Helper()
	ctx := context.Background()
	key, err := svc.EnsureSigningKey(ctx, h.tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(bundle.ManifestOf(policy.Bundle{Policies: rules}))
	if err != nil {
		t.Fatal(err)
	}
	b, err := h.env.DB.InsertBundleWithMeta(ctx, h.tenant.ID, nil, nil, key.ID, len(rules),
		store.BundleMeta{Manifest: manifest},
		func(int64) ([]byte, []byte, error) { return []byte(`{}`), []byte("sig"), nil })
	if err != nil {
		t.Fatalf("insert bundle: %v", err)
	}
	if b.HonoursCreateIncident {
		t.Fatal("a bundle inserted without the marker carries it")
	}
	return b
}

// decided is an event the named policy decided, under the named bundle.
func (h *harness) decided(p store.Policy, verdict string, bundleVersion int64) protocol.Event {
	ev := h.event(newEventID())
	ev.Verdict = protocol.VerdictSummary{Action: verdict, Enforced: verdict != "log",
		PolicyID: p.ID.String(), PolicyVersion: 1}
	ev.Agent.BundleVersion = bundleVersion
	return ev
}

func (h *harness) opensIncident(t *testing.T, ev protocol.Event) bool {
	t.Helper()
	ack := h.ingest(t, ev)
	if len(ack.Accepted) != 1 {
		t.Fatalf("accepted = %v, rejected = %v", ack.Accepted, ack.Rejected)
	}
	return h.storedEvent(t, ev.EventID).IncidentID != nil
}

func TestALogPolicyWithTheBoxTickedOpensAnIncident(t *testing.T) {
	h := newHarness(t)
	svc := h.bundles(t)
	p := h.addPolicy(t, "record-usb", policy.Log, true)
	b := publishBundle(t, h, svc)

	if !h.opensIncident(t, h.decided(p, "log", b.Version)) {
		t.Error("a log policy with Open an incident ticked opened no incident")
	}
}

func TestABlockPolicyWithTheBoxClearedOpensNone(t *testing.T) {
	h := newHarness(t)
	svc := h.bundles(t)
	p := h.addPolicy(t, "block-usb", policy.Block, false)
	b := publishBundle(t, h, svc)

	if h.opensIncident(t, h.decided(p, "block", b.Version)) {
		t.Error("a block policy with Open an incident cleared opened an incident")
	}
}

func TestWithoutAReadableChoiceTheVerdictRuleDecides(t *testing.T) {
	h := newHarness(t)
	svc := h.bundles(t)
	quiet := h.addPolicy(t, "quiet-block", policy.Block, false)
	b := publishBundle(t, h, svc)
	// Created after the publish, so the bundle does not carry it.
	stranger := h.addPolicy(t, "added-since", policy.Block, false)

	cases := []struct {
		name string
		ev   protocol.Event
		want bool
	}{
		{"a policy the bundle does not carry", h.decided(stranger, "block", b.Version), true},
		{"a bundle version that does not exist", h.decided(quiet, "block", b.Version+50), true},
		{"no bundle version", h.decided(quiet, "block", 0), true},
		{"a log event naming no bundle", h.decided(quiet, "log", 0), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := h.opensIncident(t, c.ev); got != c.want {
				t.Errorf("opened an incident = %v, want %v (the verdict rule)", got, c.want)
			}
		})
	}
}

func TestABundleFromBeforeTheCutoverKeepsTheVerdictRule(t *testing.T) {
	h := newHarness(t)
	svc := h.bundles(t)
	quiet := h.addPolicy(t, "quiet-block", policy.Block, false)
	b := h.insertPreCutoverBundle(t, svc, policy.Policy{ID: quiet.ID.String(), Version: 1,
		Action: policy.Action{Verdict: policy.Block, CreateIncident: false}})

	if !h.opensIncident(t, h.decided(quiet, "block", b.Version)) {
		t.Error("a pre-cutover bundle's block event opened no incident")
	}
}

// The trap: the editor ticked Open an incident for every verdict, so a
// record-only policy carries a true that never did anything. Neither the
// bundle live at the upgrade nor -- once 0124 has rewritten the stored value
// (store's upgrade test covers that half) -- the next publish may start
// opening incidents for it.
func TestALogPolicyStoredWithTheOldTickOpensNone(t *testing.T) {
	h := newHarness(t)
	svc := h.bundles(t)
	p := h.addPolicy(t, "record-usb", policy.Log, true)

	live := h.insertPreCutoverBundle(t, svc, policy.Policy{ID: p.ID.String(), Version: 1,
		Action: policy.Action{Verdict: policy.Log, CreateIncident: true}})
	if h.opensIncident(t, h.decided(p, "log", live.Version)) {
		t.Error("the bundle live at the upgrade opened an incident for a log policy")
	}

	// What 0124 leaves the stored policy saying, then the next publish.
	h.setVersion(t, p, policy.Log, policy.Log.OpensIncidentByDefault())
	next := publishBundle(t, h, svc)
	if h.opensIncident(t, h.decided(p, "log", next.Version)) {
		t.Error("the first publish after the upgrade opened an incident for a log policy")
	}
}

func TestAStagedPolicyKeepsTheVerdictRule(t *testing.T) {
	h := newHarness(t)
	svc := h.bundles(t)
	p := h.addPolicy(t, "block-in-notify", policy.Block, true)
	if _, err := h.env.DB.SetPolicyStage(context.Background(), h.tenant.ID, p.ID, "notify", time.Now()); err != nil {
		t.Fatal(err)
	}
	b := publishBundle(t, h, svc)

	// Compiled as a warn with create_incident cleared; a notify-stage
	// warning has always opened an incident and still does.
	if !h.opensIncident(t, h.decided(p, "warn", b.Version)) {
		t.Error("a notify-stage warning opened no incident")
	}
}

func TestASuppressedEventKeepsTheVerdictRule(t *testing.T) {
	h := newHarness(t)
	svc := h.bundles(t)
	p := h.addPolicy(t, "loud-warn", policy.Warn, true)
	b := publishBundle(t, h, svc)

	// An exception waived the policy: the event names it but carries the
	// bundle's default verdict, which is not the policy matching.
	if h.opensIncident(t, h.decided(p, "log", b.Version)) {
		t.Error("an event an exception suppressed opened an incident")
	}
}

func TestTieredLakeRoutingFollowsThePolicysChoice(t *testing.T) {
	h := newHarness(t)
	svc := h.bundles(t)
	loudLog := h.addPolicy(t, "record-loudly", policy.Log, true)
	quietBlock := h.addPolicy(t, "block-quietly", policy.Block, false)
	b := publishBundle(t, h, svc)
	st, _ := h.withLake(t, lake.ModeTiered)

	toPostgres := h.decided(loudLog, "log", b.Version)
	toLake := h.decided(quietBlock, "block", b.Version)
	ack := h.ingest(t, toPostgres, toLake)
	if len(ack.Accepted) != 2 {
		t.Fatalf("accepted = %v, rejected = %v", ack.Accepted, ack.Rejected)
	}

	events, err := h.env.DB.ListEvents(context.Background(), h.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventID != toPostgres.EventID || events[0].IncidentID == nil {
		t.Fatalf("Postgres holds %d events, want only the log event, with its incident", len(events))
	}
	found := false
	for _, r := range h.lakeRecords(t, st) {
		if r.EventID == toLake.EventID {
			found = true
		}
	}
	if !found {
		t.Error("the block event that opens no incident is not in the lake")
	}
}
