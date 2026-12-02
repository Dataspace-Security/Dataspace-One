package browser

import (
	"context"
	"encoding/base64"
	"log/slog"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// Two people signed in to one machine, served by one system agent. What an
// approver decides, and what an exception request asks for, belongs to the
// person on the connection, never to the machine or the agent's own account.

type fixedDecider struct{ result Result }

func (d fixedDecider) Evaluate(_ context.Context, obs collector.Observation) (Result, error) {
	return d.result, nil
}

func peerServer(r Result) *Server {
	return New(Options{
		Decider: fixedDecider{r},
		Log:     slog.New(slog.DiscardHandler),
		Now:     func() time.Time { return time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC) },
	})
}

func nextFiling(t *testing.T, s *Server) ApprovalFiling {
	t.Helper()
	select {
	case f := <-s.ApprovalFilings():
		return f
	default:
		t.Fatal("nothing was filed")
		return ApprovalFiling{}
	}
}

func TestOneUsersApprovalDoesNotApproveAnothersContent(t *testing.T) {
	s := peerServer(Result{Verdict: policy.Approve, Applied: true})
	alice := withPeer(context.Background(), Peer{UID: 1001, User: "alice"})
	bob := withPeer(context.Background(), Peer{UID: 1002, User: "bob"})
	prompt := Request{ID: 1, Kind: KindPrompt, PageURL: "https://chat.assistant.example/",
		Content: base64.StdEncoding.EncodeToString([]byte("summarise the Q3 customer list"))}

	if r := s.Handle(alice, prompt); r.Allow || r.Reason != ReasonApprovalPending {
		t.Fatalf("alice's first ask: %+v, want approval pending", r)
	}
	af := nextFiling(t, s)
	if af.ActorUser != "alice" {
		t.Errorf("alice's request filed for %q", af.ActorUser)
	}
	s.NoteApprovalFiled(af.DedupeKey, "req-a", approvalStatusPending)
	s.NoteApprovalDecision(af.DedupeKey, "req-a", approvalStatusApproved, "")

	// Bob sends the same content from the same machine: nobody approved
	// that, so he is asked for, under his own name.
	if r := s.Handle(bob, prompt); r.Allow || r.Reason != ReasonApprovalPending {
		t.Fatalf("bob was let through on alice's approval: %+v", r)
	}
	bf := nextFiling(t, s)
	if bf.ActorUser != "bob" || bf.DedupeKey == af.DedupeKey {
		t.Errorf("bob's filing = %q under key %q; want his own key (alice's is %q)", bf.ActorUser, bf.DedupeKey, af.DedupeKey)
	}

	// Alice's approval still stands for her.
	if r := s.Handle(alice, prompt); !r.Allow || r.Reason != ReasonApproved {
		t.Fatalf("alice's approved retry: %+v", r)
	}
}

func TestAnExceptionIsFiledForThePersonOnTheConnection(t *testing.T) {
	s := peerServer(Result{Verdict: policy.Block, Applied: true,
		PolicyID: "7f6f1d0e-1111-4222-8333-944455556666", PolicyName: "No customer data to personal webmail"})
	alice := withPeer(context.Background(), Peer{UID: 1001, User: "alice"})
	bob := withPeer(context.Background(), Peer{UID: 1002, User: "bob"})
	upload := Request{ID: 1, Kind: KindUpload, PageURL: "https://mail.personal.example/",
		FileName: "customers.csv", Content: base64.StdEncoding.EncodeToString([]byte("a,b\n"))}
	ask := func(token string) Request {
		return Request{ID: 2, Kind: KindException, ExceptionToken: token,
			Reason: "Sending the monthly reconciliation to the auditor", Duration: "1d"}
	}

	aliceBlocked := s.Handle(alice, upload)
	bobBlocked := s.Handle(bob, upload)
	if aliceBlocked.ExceptionToken == "" || bobBlocked.ExceptionToken == "" {
		t.Fatal("a block offered no exception")
	}

	// Alice's token from Bob's connection is not his to spend, and is
	// still Alice's afterwards.
	if r := s.Handle(bob, ask(aliceBlocked.ExceptionToken)); r.Reason == ReasonExceptionRequested {
		t.Fatalf("bob filed an exception on alice's offer: %+v", r)
	}
	if r := s.Handle(alice, ask(aliceBlocked.ExceptionToken)); r.Reason != ReasonExceptionRequested {
		t.Fatalf("alice's own request: %+v", r)
	}
	af := nextFiling(t, s)
	if af.ActorUser != "alice" {
		t.Errorf("alice's exception filed for %q, want alice", af.ActorUser)
	}

	// Bob asking about the same policy and destination files his own
	// request, not "already asked".
	if r := s.Handle(bob, ask(bobBlocked.ExceptionToken)); r.Reason != ReasonExceptionRequested {
		t.Fatalf("bob's own request: %+v", r)
	}
	bf := nextFiling(t, s)
	if bf.ActorUser != "bob" || bf.DedupeKey == af.DedupeKey {
		t.Errorf("bob's exception = %q under %q; alice's is under %q", bf.ActorUser, bf.DedupeKey, af.DedupeKey)
	}
}

// On a connection nobody identified (the Windows pipe today), the filing
// carries whoever the prompt was answered to -- the agent's default, which
// the agent fills in -- exactly as before.
func TestAnUnidentifiedConnectionKeepsTheAgentsDefault(t *testing.T) {
	s := peerServer(Result{Verdict: policy.Block, Applied: true, PolicyID: "p-1"})
	upload := Request{ID: 1, Kind: KindUpload, PageURL: "https://mail.personal.example/",
		FileName: "a.csv", Content: base64.StdEncoding.EncodeToString([]byte("x"))}
	blocked := s.Handle(context.Background(), upload)
	r := s.Handle(context.Background(), Request{ID: 2, Kind: KindException, ExceptionToken: blocked.ExceptionToken,
		Reason: "a perfectly good reason", Duration: "1h"})
	if r.Reason != ReasonExceptionRequested {
		t.Fatalf("resp = %+v", r)
	}
	if f := nextFiling(t, s); f.ActorUser != "" {
		t.Errorf("ActorUser = %q, want empty so the agent's default applies", f.ActorUser)
	}
}
