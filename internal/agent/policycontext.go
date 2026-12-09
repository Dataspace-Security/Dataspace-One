package agent

import (
	"github.com/dataspace-security/dssone/internal/agent/isolation"
	"github.com/dataspace-security/dssone/internal/agent/netctx"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// policyContext feeds the decision loop's context conditions (PRD 3.2): the
// device's network facts, read locally, and the server's device context from
// the signed ops document the isolation manager holds and persists, so an
// offline device keeps the last facts it was given.
type policyContext struct {
	net *netctx.Reader
	ops *isolation.Manager
}

func (p policyContext) Network() policy.NetworkFacts { return p.net.Facts() }

func (p policyContext) Device() *protocol.DeviceContext {
	if p.ops == nil {
		return nil
	}
	return p.ops.Context()
}

// wirePolicyContext connects the loop to its context source. Called once the
// ops manager exists.
func (a *Agent) wirePolicyContext() {
	if a.loop == nil {
		return
	}
	a.loop.SetContextSource(policyContext{net: netctx.New(), ops: a.ops})
}
