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
	b   *policy.Bundle
	err error
}

func (f fakeBundles) Latest(context.Context, uuid.UUID, *uuid.UUID) (policy.SignedBundle, error) {
	if f.err != nil {
		return policy.SignedBundle{}, f.err
	}
	raw, _ := json.Marshal(f.b)
	return policy.SignedBundle{Version: f.b.Version, Payload: raw}, nil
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
	s := New(fakeBundles{b: b}, rec, func() time.Time { return time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC) })
	return s, rec, store.MailAddinPrincipal{TenantID: uuid.New(), DeviceID: uuid.New(), TokenID: uuid.New()}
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
	if ev.Channel != "email" || ev.Operation != "send" || ev.Actor.User != "Asha@Bank.example" {
		t.Errorf("event = %s/%s by %q", ev.Channel, ev.Operation, ev.Actor.User)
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
	s := New(fakeBundles{err: bundle.ErrNoBundle}, rec, nil)
	got, err := s.Check(context.Background(), store.MailAddinPrincipal{TenantID: uuid.New(), DeviceID: uuid.New()},
		Request{Mailbox: "a@bank.example", Body: pan, Recipients: []string{"gmail.com"}})
	if err != nil || !got.Allow {
		t.Fatalf("got %+v, %v", got, err)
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
