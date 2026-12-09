package agent

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/aiproxy"
	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// serveAIProxy judges direct calls to the named AI APIs. It stops when ctx
// ends. It listens only on loopback, and it refuses every other host.
func (a *Agent) serveAIProxy(ctx context.Context, addr string) {
	if !loopback(addr) {
		a.log.Warn("ai proxy refused a non-loopback listen address", "addr", addr)
		return
	}
	proxy, err := aiproxy.New(a.judgeAICall)
	if err != nil {
		a.log.Warn("ai proxy did not start", "err", err)
		return
	}
	srv := &http.Server{Addr: addr, Handler: proxy, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()
	if err := srv.ListenAndServe(); err != nil && ctx.Err() == nil {
		a.log.Warn("ai proxy stopped", "err", err)
	}
}

func (a *Agent) judgeAICall(host string, body []byte) (bool, string) {
	obs := collector.Observation{
		Channel:     collector.ChannelAIPrompt,
		Operation:   collector.OpPrompt,
		OccurredAt:  time.Now(),
		Inline:      []byte(aiproxy.PromptText(body)),
		Destination: collector.Destination{Kind: "ai_api", Domain: host},
		Source:      "ai_proxy",
	}
	if a.ops != nil {
		if _, _, isolated := a.ops.Isolated(); isolated {
			return true, "this device is isolated"
		}
	}
	result, err := a.loop.Evaluate(obs)
	if err != nil {
		a.log.Warn("ai proxy could not decide", "host", host, "err", err)
		return false, ""
	}
	a.record(result, "ai-proxy")
	// Applied is false in monitor mode and while the emergency stop is on.
	// Justify, approve and redact are not a clear allow: the proxy has no
	// prompt and must not forward the unredacted body.
	hold := result.Verdict.Blocks() || result.Verdict.RequiresJustification() || result.Verdict.RequiresApproval() || result.RedactedContent != ""
	if result.Applied && hold {
		a.loop.Settle(result, true)
		if result.Message != "" {
			return true, result.Message
		}
		return true, "blocked by policy"
	}
	// A call that goes out spends a one-time approval. Leaving it unsettled
	// would let one approval cover every later prompt.
	a.loop.Settle(result, result.Applied)
	return false, ""
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
