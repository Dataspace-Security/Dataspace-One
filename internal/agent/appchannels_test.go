package agent_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// A policy naming the messaging channel starts the app gate; a Slack upload
// of restricted data, as the gate would ask about it, is denied in enforce
// mode and reported with the app as the destination.
func TestAMessagingPolicyStartsTheGateAndBlocksAnUpload(t *testing.T) {
	type asked struct {
		resp     verdict.Response
		channels map[string]bool
	}
	got := make(chan asked, 1)
	dir := t.TempDir()
	path := filepath.Join(dir, "customers.csv")
	if err := os.WriteFile(path, []byte("name,aadhaar\nA Sharma,"+synthAadhaar(t)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	restore := agent.ReplaceAppGate(func(ctx context.Context, srv *verdict.Server, opt verdict.AppGateOptions) error {
		resp := srv.Decide(ctx, verdict.Request{
			Channel: "messaging", Operation: "upload", Path: path, Size: 40,
			Process: "/usr/lib/slack/slack", User: "priya", DestKind: "external", DestDomain: "slack",
		})
		select {
		case got <- asked{resp, opt.Channels()}:
		default:
		}
		<-ctx.Done()
		return nil
	})
	defer restore()

	h := newHarness(t)
	ctx := t.Context()
	p, err := h.env.DB.CreatePolicy(ctx, store.Policy{TenantID: h.tenant.ID, Name: "no-pii-to-chat", Enabled: true, Severity: "high", EvalOrder: 100})
	if err != nil {
		t.Fatal(err)
	}
	doc := policy.PolicyDocument{
		Match: policy.Condition{
			Channel: []policy.Channel{policy.Messaging},
			Data:    &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8},
		},
		Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.bundles.Publish(ctx, h.tenant.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	cfg := h.agentConfig()
	cfg.Mode = config.ModeEnforce
	h.start(t, cfg)

	select {
	case a := <-got:
		if !a.channels["messaging"] || a.channels["bluetooth"] {
			t.Fatalf("channels %v", a.channels)
		}
		if a.resp.Decision != verdict.DecisionDeny {
			t.Fatalf("decision %d, want deny", a.resp.Decision)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("the gate was not started for a messaging policy")
	}
	waitFor(t, "the messaging block to reach the control plane", 20*time.Second, func() bool {
		for _, e := range h.events(t) {
			if e.Channel == "messaging" && e.Enforced && filepath.Base(e.ObjectPath) == "customers.csv" {
				return true
			}
		}
		return false
	})
}
