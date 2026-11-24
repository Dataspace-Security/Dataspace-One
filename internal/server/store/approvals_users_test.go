package store_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// Two people on one machine asking about the same content are two requests:
// an approver decides that this person may send it, not that anyone at the
// machine may. The agent now puts the person in its dedupe key
// (internal/agent/browser/approvals.go), but an agent from before that, or
// one that gets it wrong, must not be able to fold a second person's request
// into the first's -- the second would then be answered with the first
// person's decision.
func TestDifferentPeopleOnOneDeviceGetTheirOwnRequests(t *testing.T) {
	env := storetest.Start(t)
	tenant, device := seedApprovalDevice(t, env, "approve-users-"+uuid.NewString())
	ctx := context.Background()

	for _, file := range map[string]func(actor string) (store.ApprovalRequest, error){
		"approval": func(actor string) (store.ApprovalRequest, error) {
			return env.DB.CreateApprovalRequest(ctx, tenant.ID, device.ID, "shared-key", "ai_prompt", actor, "message")
		},
		"exception": func(actor string) (store.ApprovalRequest, error) {
			return env.DB.CreateExceptionRequest(ctx, tenant.ID, device.ID, store.ExceptionRequest{
				DedupeKey: "shared-exception-key", Channel: "ai_prompt", ActorUser: actor,
				Message: "message", Reason: "a client asked for it", Duration: "1d",
			})
		},
	} {
		alice, err := file("alice")
		if err != nil {
			t.Fatal(err)
		}
		bob, err := file("bob")
		if err != nil {
			t.Fatal(err)
		}
		if bob.ID == alice.ID || bob.Deduped {
			t.Fatalf("bob's request was folded into alice's (%s)", alice.ID)
		}
		if got, err := env.DB.GetApprovalRequest(ctx, tenant.ID, bob.ID); err != nil || got.ActorUser != "bob" {
			t.Fatalf("bob's request = %+v, %v", got, err)
		}
		if got, err := env.DB.GetApprovalRequest(ctx, tenant.ID, alice.ID); err != nil || got.ActorUser != "alice" {
			t.Fatalf("alice's request = %+v, %v", got, err)
		}

		// Each person's retry still lands on their own request.
		bobAgain, err := file("bob")
		if err != nil {
			t.Fatal(err)
		}
		aliceAgain, err := file("alice")
		if err != nil {
			t.Fatal(err)
		}
		if bobAgain.ID != bob.ID || !bobAgain.Deduped || aliceAgain.ID != alice.ID || !aliceAgain.Deduped {
			t.Fatalf("retries: bob %s (want %s), alice %s (want %s)", bobAgain.ID, bob.ID, aliceAgain.ID, alice.ID)
		}

		// No person named: as before, one request for the machine.
		anon, err := file("")
		if err != nil {
			t.Fatal(err)
		}
		anonAgain, err := file("")
		if err != nil {
			t.Fatal(err)
		}
		if anon.ID == alice.ID || anon.ID == bob.ID || anonAgain.ID != anon.ID {
			t.Fatalf("unattributed: %s then %s", anon.ID, anonAgain.ID)
		}
	}

	pending, err := env.DB.ListPendingApprovals(ctx, tenant.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 6 {
		t.Fatalf("pending = %d, want 6 (alice, bob and nobody, for each kind)", len(pending))
	}
}
