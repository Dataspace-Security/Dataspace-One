package agent_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/sessionipc"
)

// A screenshot-channel policy with a watermark makes the agent tell each
// person's session helper to show who they are and which device this is.
func TestAWatermarkPolicyReachesTheSessionHelper(t *testing.T) {
	h := newHarness(t)
	ctx := t.Context()
	p, err := h.env.DB.CreatePolicy(ctx, store.Policy{TenantID: h.tenant.ID, Name: "mark-screens", Enabled: true, Severity: "low", EvalOrder: 100})
	if err != nil {
		t.Fatal(err)
	}
	doc := policy.PolicyDocument{
		Match:  policy.Condition{Channel: []policy.Channel{policy.Screenshot}},
		Action: policy.Action{Verdict: policy.Log, Watermark: true},
	}
	if _, err := h.env.DB.PublishVersion(ctx, h.tenant.ID, p.ID, doc, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.bundles.Publish(ctx, h.tenant.ID, nil, nil); err != nil {
		t.Fatal(err)
	}
	a := h.start(t, h.agentConfig())
	waitFor(t, "policy to reach the agent", 20*time.Second, func() bool { return a.BundleVersion() > 0 })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = a.ServeSession(sctx, ln, `CORP\priya`) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	m, err := sessionipc.NewConn(c).Read()
	if err != nil {
		t.Fatal(err)
	}
	if m.Type != sessionipc.TypeWatermark || !strings.HasPrefix(m.Watermark, `CORP\priya · `) {
		t.Fatalf("%+v", m)
	}
}
