package mailcheck

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

type fakeBundles struct {
	latest *policy.Bundle
	// gate stands in for the rollout gate: when set, LatestForRing returns the
	// bundle it says is visible at that ring (nil: none), the way
	// store.LatestBundleForRing does.
	gate func(ring int16) *policy.Bundle
	err  error
}

func (f fakeBundles) LatestForRing(_ context.Context, _ uuid.UUID, _ *uuid.UUID, ring int16) (policy.SignedBundle, error) {
	if f.err != nil {
		return policy.SignedBundle{}, f.err
	}
	b := f.latest
	if f.gate != nil {
		b = f.gate(ring)
	}
	if b == nil {
		return policy.SignedBundle{}, bundle.ErrNoBundle
	}
	raw, _ := json.Marshal(b)
	return policy.SignedBundle{Version: b.Version, Payload: raw}, nil
}

// fakeRings stands in for store.DB's DeviceRing: which rollout ring an add-in
// device sits in.
type fakeRings map[uuid.UUID]int16

func (f fakeRings) DeviceRing(_ context.Context, _ uuid.UUID, deviceID uuid.UUID) (int16, error) {
	if r, ok := f[deviceID]; ok {
		return r, nil
	}
	return store.MaxRing, nil
}

type fakeRecorder struct {
	devices []tenancy.Device
	events  []protocol.Event
}

func (f *fakeRecorder) Ingest(_ context.Context, d tenancy.Device, b protocol.EventBatch) (protocol.BatchAck, error) {
	f.devices = append(f.devices, d)
	f.events = append(f.events, b.Events...)
	ack := protocol.BatchAck{}
	for _, e := range b.Events {
		ack.Accepted = append(ack.Accepted, e.EventID)
	}
	return ack, nil
}

func rule(id string, verdict policy.Verdict, kinds ...string) policy.Policy {
	match := []policy.Condition{
		{Channel: []policy.Channel{policy.Email}},
		{Data: &policy.DataCondition{Detector: "pan"}},
	}
	if len(kinds) > 0 {
		match = append(match, policy.Condition{Destination: &policy.DestinationSel{Kinds: kinds}})
	}
	return policy.Policy{ID: id, Version: 1, Name: id, Enabled: true,
		Match:  policy.Condition{All: match},
		Action: policy.Action{Verdict: verdict, Reasons: []string{"Client asked for it"}}}
}

func service(t *testing.T, policies ...policy.Policy) (*Service, *fakeRecorder, store.MailAddinPrincipal) {
	t.Helper()
	rec := &fakeRecorder{}
	b := &policy.Bundle{Version: 7, DefaultVerdict: policy.Log, Policies: policies,
		CorporateDomains: []string{"bank.example"}}
	who := store.MailAddinPrincipal{TenantID: uuid.New(), DeviceID: uuid.New(), TokenID: uuid.New()}
	s := New(fakeBundles{latest: b, gate: func(int16) *policy.Bundle { return b }},
		fakeRings{who.DeviceID: store.MaxRing}, rec,
		func() time.Time { return time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC) })
	return s, rec, who
}

const pan = "Customer PAN ABCPE1234F, please process."

func TestAnExternalRecipientRuleBlocksAndRecords(t *testing.T) {
	s, rec, who := service(t, rule("ext", policy.Block, "external"))
	got, err := s.Check(context.Background(), who, Request{
		Mailbox: "Asha@Bank.example", Subject: "KYC", Body: pan,
		Recipients: []string{"partner.example", "bank.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Allow || got.Verdict != VerdictBlock || got.PolicyName != "ext" {
		t.Fatalf("got %+v", got)
	}
	if !got.Recorded || len(rec.events) != 1 {
		t.Fatalf("recorded = %v, events = %d", got.Recorded, len(rec.events))
	}
	ev := rec.events[0]
	if ev.Channel != "email" || ev.Operation != "send" {
		t.Errorf("event = %s/%s", ev.Channel, ev.Operation)
	}
	if ev.Destination.Kind != "external" || ev.Destination.Domain != "partner.example" {
		t.Errorf("destination = %+v", ev.Destination)
	}
	if rec.devices[0].DeviceID != who.DeviceID || rec.devices[0].TenantID != who.TenantID {
		t.Errorf("recorded against %+v", rec.devices[0])
	}
	if ev.Agent.Version != AgentVersion || ev.Agent.BundleVersion != 7 {
		t.Errorf("agent = %+v", ev.Agent)
	}
	// Events carry no content.
	raw, _ := json.Marshal(ev)
	if strings.Contains(string(raw), "ABCPE1234F") || strings.Contains(string(raw), "KYC") {
		t.Errorf("the event carries message content: %s", raw)
	}
}

// The add-in's token is in every mailbox's manifest, so the mailbox it posts
// is whatever the caller chose. A check naming somebody else's mailbox is
// still answered, but the recorded event names nobody: the claim sits beside
// it as an unverified mailbox, so no incident can be opened against the
// person it names.
func TestAForgedMailboxIsNotTheEventsUser(t *testing.T) {
	s, rec, who := service(t, rule("ext", policy.Block, "external"))
	got, err := s.Check(context.Background(), who, Request{
		Mailbox: "ceo@bank.example", Body: pan, Recipients: []string{"gmail.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The verdict is still the add-in's to act on.
	if got.Allow || got.Verdict != VerdictBlock || !got.Recorded {
		t.Fatalf("got %+v", got)
	}
	if len(rec.events) != 1 {
		t.Fatalf("events = %d", len(rec.events))
	}
	a := rec.events[0].Actor
	if a.User != "" || a.SID != "" {
		t.Errorf("the claimed mailbox became the actor: %+v", a)
	}
	if a.UnverifiedMailbox != "ceo@bank.example" {
		t.Errorf("unverified mailbox = %q", a.UnverifiedMailbox)
	}
	raw, _ := json.Marshal(rec.events[0])
	if !strings.Contains(string(raw), `"user":""`) || !strings.Contains(string(raw), `"unverified_mailbox":"ceo@bank.example"`) {
		t.Errorf("wire actor = %s", raw)
	}
}

func TestInsideTheOrganisationTheRuleDoesNotFire(t *testing.T) {
	s, rec, who := service(t, rule("ext", policy.Block, "external"))
	got, err := s.Check(context.Background(), who, Request{
		Mailbox: "asha@bank.example", Body: pan, Recipients: []string{"bank.example", "ops.bank.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Allow || got.Verdict != VerdictAllow {
		t.Fatalf("got %+v", got)
	}
	// A PAN is confidential data, so the allowed message is still a record
	// of where it went, as it is on the endpoint.
	if !got.Recorded || len(rec.events) != 1 {
		t.Errorf("recorded = %v", got.Recorded)
	}

	// Ordinary mail that no policy matched is not a policy event: nothing is
	// recorded about this person's mail.
	got, err = s.Check(context.Background(), who, Request{
		Mailbox: "asha@bank.example", Body: "Lunch at one?", Recipients: []string{"gmail.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Allow || got.Recorded || len(rec.events) != 1 {
		t.Errorf("an ordinary message was recorded: %+v", got)
	}
}

func TestJustifyAsksThenRecordsTheReasonOnce(t *testing.T) {
	s, rec, who := service(t, rule("why", policy.Justify))
	req := Request{Mailbox: "asha@bank.example", Body: pan, Recipients: []string{"gmail.com"}}
	got, err := s.Check(context.Background(), who, req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Allow || got.Verdict != VerdictJustify || len(got.Reasons) != 1 {
		t.Fatalf("first answer %+v", got)
	}
	if len(rec.events) != 0 {
		t.Fatal("an unanswered justify was recorded")
	}
	req.Justification = "Client asked for it: KYC refresh"
	got, err = s.Check(context.Background(), who, req)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Allow || len(rec.events) != 1 {
		t.Fatalf("second answer %+v, events %d", got, len(rec.events))
	}
	if rec.events[0].Verdict.Justification != req.Justification {
		t.Errorf("justification = %q", rec.events[0].Verdict.Justification)
	}
}

func TestAttachmentsAreRead(t *testing.T) {
	s, _, who := service(t, rule("ext", policy.Block, "external"))
	got, err := s.Check(context.Background(), who, Request{
		Mailbox: "asha@bank.example", Body: "see attached", Recipients: []string{"gmail.com"},
		Attachments: []Attachment{{Name: "kyc.csv", Content: base64.StdEncoding.EncodeToString([]byte("name,pan\nA,ABCPE1234F\n"))}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictBlock {
		t.Errorf("a PAN in an attachment: %+v", got)
	}
}

func TestNoBundleAllows(t *testing.T) {
	rec := &fakeRecorder{}
	s := New(fakeBundles{err: bundle.ErrNoBundle}, nil, rec, nil)
	got, err := s.Check(context.Background(), store.MailAddinPrincipal{TenantID: uuid.New(), DeviceID: uuid.New()},
		Request{Mailbox: "a@bank.example", Body: pan, Recipients: []string{"gmail.com"}})
	if err != nil || !got.Allow {
		t.Fatalf("got %+v, %v", got, err)
	}
}

// A bundle still moving through the rings (or halted) must not be enforced by
// the add-in for a device whose ring it has not reached: the add-in serves the
// same rollout-gated bundle the endpoints in that ring run, not the raw newest
// signed bundle.
func TestTheAddInEnforcesTheRolloutGatedBundle(t *testing.T) {
	rec := &fakeRecorder{}
	tenant := uuid.New()
	pilotDev := uuid.New()
	generalDev := uuid.New()

	// The published bundle everyone has had: nothing about email.
	// The new bundle (v9) has a rule that blocks a PAN to an outside recipient
	// in Gmail; it is still in the pilot ring, so it is not yet in force for
	// the canary or the general population.
	old := &policy.Bundle{Version: 7, DefaultVerdict: policy.Log,
		CorporateDomains: []string{"bank.example"}}
	strict := &policy.Bundle{Version: 9, DefaultVerdict: policy.Log,
		CorporateDomains: []string{"bank.example"},
		Policies:         []policy.Policy{rule("ext", policy.Block, "external")}}

	s := New(
		fakeBundles{gate: func(ring int16) *policy.Bundle {
			if ring >= store.MaxRing {
				return strict
			}
			return old
		}},
		fakeRings{pilotDev: store.RingCanary, generalDev: store.MaxRing}, rec, nil)

	// The add-in for a device in the canary ring runs v7: a PAN to Gmail is
	// not blocked. This is the exact shape of the bug -- the raw-newest
	// bundle (v9) would block it.
	got, err := s.Check(context.Background(),
		store.MailAddinPrincipal{TenantID: tenant, DeviceID: pilotDev},
		Request{Mailbox: "asha@bank.example", Body: pan, Recipients: []string{"gmail.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictAllow || !got.Allow {
		t.Fatalf("a canary-ring add-in enforced the pilot-ring bundle: %+v, want allow", got)
	}

	// The add-in for a device in the general ring runs v9: the same message
	// blocks there.
	got, err = s.Check(context.Background(),
		store.MailAddinPrincipal{TenantID: tenant, DeviceID: generalDev},
		Request{Mailbox: "asha@bank.example", Body: pan, Recipients: []string{"gmail.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != VerdictBlock || got.Allow {
		t.Fatalf("the general-ring add-in did not enforce the rollout-completed bundle: %+v, want block", got)
	}
}

func TestMalformedRequestsAreRefused(t *testing.T) {
	s, _, who := service(t)
	for name, req := range map[string]Request{
		"no mailbox":     {Body: "x"},
		"bad attachment": {Mailbox: "a@b.example", Attachments: []Attachment{{Name: "x", Content: "%%%"}}},
		"too many":       {Mailbox: "a@b.example", Attachments: make([]Attachment, MaxAttachments+1)},
	} {
		if _, err := s.Check(context.Background(), who, req); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestConcurrencyIsBoundedPerTenant(t *testing.T) {
	s, _, who := service(t)
	for i := 0; i < MaxConcurrentPerTenant; i++ {
		if !s.acquire(who.TenantID) {
			t.Fatalf("slot %d refused", i)
		}
	}
	if _, err := s.Check(context.Background(), who, Request{Mailbox: "a@b.example"}); !errors.Is(err, ErrTooMany) {
		t.Errorf("err = %v, want ErrTooMany", err)
	}
	if !s.acquire(uuid.New()) {
		t.Error("another tenant was refused")
	}
}
