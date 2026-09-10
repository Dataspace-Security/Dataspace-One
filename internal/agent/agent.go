// Package agent wires the endpoint agent together.
//
// The shape is the one in docs/ARCHITECTURE.md §4:
//
//	collectors -> decision loop -> verdict -> spool -> sync
//
// Nothing in the observation path waits on the network. The decision loop reads
// policy from a local cache and writes results to a local spool; uploading is a
// separate goroutine that can fail, back off, and retry for a week without the
// endpoint noticing.
package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dataspace-security/dlp/internal/agent/client"
	"github.com/dataspace-security/dlp/internal/agent/collector"
	"github.com/dataspace-security/dlp/internal/agent/collectors"
	"github.com/dataspace-security/dlp/internal/agent/config"
	"github.com/dataspace-security/dlp/internal/agent/decision"
	"github.com/dataspace-security/dlp/internal/agent/policycache"
	"github.com/dataspace-security/dlp/internal/agent/spool"
	"github.com/dataspace-security/dlp/internal/protocol"
)

// observationBuffer is how many observations may queue ahead of the decision
// loop.
//
// Bounded on purpose. An unbounded channel turns a burst -- a sync client
// rewriting ten thousand files -- into unbounded memory growth on someone's
// laptop, and the agent's memory ceiling is a hard product requirement. When
// this fills, collectors block, which is the correct backpressure: better to
// notice a file late than to be killed by the OOM killer and notice nothing.
const observationBuffer = 1024

// Agent is a running endpoint agent.
type Agent struct {
	cfg   config.Config
	id    config.Identity
	log   *slog.Logger
	spool *spool.Spool
	cache *policycache.Cache
	loop  *decision.Loop

	// client is replaced on certificate renewal, so it is guarded.
	clientMu sync.RWMutex
	client   *client.Client

	collectors []collector.Collector

	started  time.Time
	crashes  atomic.Int64
	dropped  atomic.Int64
	inspects atomic.Int64
	verdicts atomic.Int64
}

// Options assemble an agent.
type Options struct {
	Config   config.Config
	Identity config.Identity
	Version  string
	Log      *slog.Logger

	// Collectors overrides the default set. Empty means every channel this
	// platform supports.
	//
	// A real product requirement, not only a test seam: licence tiers gate
	// which channels a device may watch, and an admin investigating agent load
	// needs to be able to turn one off without uninstalling.
	Collectors []collector.Collector
}

func New(opt Options) (*Agent, error) {
	if err := opt.Config.Validate(); err != nil {
		return nil, err
	}
	if !opt.Identity.Valid() {
		return nil, errors.New("agent: identity is not enrolled")
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}

	key, err := config.SpoolKey(opt.Config.DataDir)
	if err != nil {
		return nil, err
	}
	cipher, err := spool.NewAESCipher(key)
	if err != nil {
		return nil, err
	}
	queue, err := spool.Open(spool.Options{
		Dir:      opt.Config.DataDir + string(os.PathSeparator) + "spool",
		MaxBytes: opt.Config.SpoolMaxBytes,
		Cipher:   cipher,
	})
	if err != nil {
		return nil, err
	}

	if len(opt.Identity.BundleSigningKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("agent: enrollment did not supply a bundle signing key to pin")
	}
	cache, err := policycache.Open(
		opt.Config.DataDir+string(os.PathSeparator)+"policy",
		ed25519.PublicKey(opt.Identity.BundleSigningKey))
	if err != nil {
		return nil, err
	}

	api, err := client.New(opt.Config.ServerURL, opt.Identity, opt.Config.InsecureSkipVerify)
	if err != nil {
		return nil, err
	}

	user := collectors.CurrentUser()
	actor := func() collector.Actor {
		return collector.Actor{User: user, Process: "dlp-agent"}
	}

	enabled := opt.Collectors
	if len(enabled) == 0 {
		enabled = []collector.Collector{
			collectors.NewFileCollector(opt.Config.WatchPaths, actor),
			collectors.NewRemovableCollector(actor),
			collectors.NewNetworkShareCollector(actor),
			collectors.NewClipboardCollector(actor),
			collectors.NewPrintCollector(actor),
		}
	}

	a := &Agent{
		cfg:   opt.Config,
		id:    opt.Identity,
		log:   opt.Log,
		spool: queue,
		cache: cache,
		loop: decision.New(cache, decision.Options{
			MaxInspectBytes: opt.Config.MaxInspectBytes,
			Enforce:         opt.Config.Mode == config.ModeEnforce,
			AgentVersion:    opt.Version,
			DefaultUser:     user,
			DeviceID:        opt.Identity.DeviceID,
		}),
		client:     api,
		collectors: enabled,
	}
	return a, nil
}

// Run starts every loop and returns when ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	a.started = time.Now()
	a.log.Info("agent starting",
		"device_id", a.id.DeviceID,
		"mode", a.cfg.Mode,
		"bundle_version", a.cache.Version(),
		"collectors", len(a.collectors))

	observations := make(chan collector.Observation, observationBuffer)

	var wg sync.WaitGroup
	start := func(name string, fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer a.recoverLoop(name)
			fn()
		}()
	}

	for _, c := range a.collectors {
		c := c
		start("collector:"+c.Name(), func() {
			if err := c.Run(ctx, observations); err != nil && ctx.Err() == nil {
				a.log.Warn("collector stopped", "collector", c.Name(), "err", err)
			}
		})
	}

	// One decision worker per core, capped. Content inspection is CPU-bound and
	// the agent's whole budget is 2% of one core averaged -- more workers would
	// finish a burst faster and blow the ceiling doing it.
	workers := min(runtime.NumCPU(), 4)
	for i := 0; i < workers; i++ {
		start("decide", func() { a.decideLoop(ctx, observations) })
	}

	start("upload", func() { a.uploadLoop(ctx) })
	start("heartbeat", func() { a.heartbeatLoop(ctx) })
	start("policy", func() { a.policyLoop(ctx) })

	<-ctx.Done()
	a.log.Info("agent stopping")

	// Collectors exit on ctx; draining observations lets in-flight work finish
	// rather than being lost.
	wg.Wait()
	a.drain(observations)

	return a.spool.Close()
}

// recoverLoop keeps one failing loop from taking the process down.
//
// A crashed agent is a machine with no protection and no telemetry saying so.
// The crash counter goes to the server on the next heartbeat, which is what
// makes a bad release visible during a staged rollout instead of after it.
func (a *Agent) recoverLoop(name string) {
	if v := recover(); v != nil {
		a.crashes.Add(1)
		a.log.Error("loop panicked", "loop", name, "panic", v)
	}
}

func (a *Agent) decideLoop(ctx context.Context, in <-chan collector.Observation) {
	for {
		select {
		case <-ctx.Done():
			return
		case obs, ok := <-in:
			if !ok {
				return
			}
			a.handle(obs)
		}
	}
}

// handle evaluates one observation and spools the result.
func (a *Agent) handle(obs collector.Observation) {
	defer func() {
		if v := recover(); v != nil {
			// One malformed file must not stop the loop. This is the code that
			// parses attacker-influenced content, so it is where a panic is
			// most likely and least acceptable.
			a.crashes.Add(1)
			a.log.Error("decision panicked", "path", obs.Object.Path, "panic", v)
		}
	}()

	result, err := a.loop.Evaluate(obs)
	if err != nil {
		return
	}
	a.verdicts.Add(1)
	if result.Inspected {
		a.inspects.Add(1)
	}

	// Allowed-and-uninteresting activity is not worth a round trip. Without
	// this an idle laptop still ships tens of thousands of events a day saying
	// nothing happened, and the 100 MB/day uplink budget is gone.
	if !worthReporting(result) {
		return
	}

	if err := a.spool.Append(result.Event); err != nil {
		a.dropped.Add(1)
		a.log.Warn("could not spool event", "err", err)
	}
}

// worthReporting decides what leaves the endpoint.
func worthReporting(r decision.Result) bool {
	switch r.Verdict {
	case "", "allow":
		// Still report an allowed operation when sensitive data was involved:
		// "restricted data went to a USB stick and policy permitted it" is
		// exactly what a compliance review needs to see.
		return r.Event.Classification.Label == "RESTRICTED" ||
			r.Event.Classification.Label == "CONFIDENTIAL"
	default:
		return true
	}
}

func (a *Agent) drain(in <-chan collector.Observation) {
	for {
		select {
		case obs, ok := <-in:
			if !ok {
				return
			}
			a.handle(obs)
		default:
			return
		}
	}
}

// --- Sync loops -----------------------------------------------------------

func (a *Agent) uploadLoop(ctx context.Context) {
	backoff := newBackoff()
	ticker := time.NewTicker(a.cfg.UploadInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		for {
			sent, err := a.uploadBatch(ctx)
			if err != nil {
				if errors.Is(err, client.ErrUnauthorized) {
					a.log.Error("control plane rejected our certificate; re-enrollment required")
					return
				}
				wait := backoff.next()
				a.log.Debug("upload failed, backing off", "err", err, "retry_in", wait)
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				break
			}
			backoff.reset()
			if sent == 0 {
				break // spool is empty
			}
		}
	}
}

// uploadBatch sends one batch and acknowledges what the server took.
func (a *Agent) uploadBatch(ctx context.Context) (int, error) {
	entries, err := a.spool.Peek(a.cfg.UploadBatchSize)
	if err != nil {
		return 0, err
	}
	if len(entries) == 0 {
		return 0, nil
	}

	batch := protocol.EventBatch{Events: make([]protocol.Event, 0, len(entries))}
	byEventID := make(map[string]string, len(entries))
	for _, e := range entries {
		e.Event.SentAt = time.Now().UTC()
		batch.Events = append(batch.Events, e.Event)
		byEventID[e.Event.EventID] = e.Name
	}

	ack, err := a.api().Upload(ctx, batch)
	if err != nil {
		return 0, err
	}

	// Remove everything the server has a final answer about. Rejected events
	// are removed too: the server will never accept them, and retrying forever
	// would wedge the queue behind one bad event.
	var done []string
	for _, id := range ack.Accepted {
		if name, ok := byEventID[id]; ok {
			done = append(done, name)
		}
	}
	for _, id := range ack.Duplicate {
		if name, ok := byEventID[id]; ok {
			done = append(done, name)
		}
	}
	for id, reason := range ack.Rejected {
		if name, ok := byEventID[id]; ok {
			done = append(done, name)
			a.log.Warn("event rejected by control plane", "event_id", id, "reason", reason)
		}
	}

	if err := a.spool.Ack(done); err != nil {
		return 0, err
	}
	return len(done), nil
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	backoff := newBackoff()
	// Jitter the first beat so a fleet restarted together does not arrive in
	// lockstep for the rest of its life.
	timer := time.NewTimer(jitter(a.cfg.HeartbeatInterval))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		resp, err := a.api().Heartbeat(ctx, a.heartbeat())
		switch {
		case errors.Is(err, client.ErrUnauthorized):
			a.log.Error("control plane rejected our certificate; re-enrollment required")
			return
		case err != nil:
			a.log.Debug("heartbeat failed", "err", err)
			timer.Reset(backoff.next())
			continue
		}
		backoff.reset()

		if resp.RenewCertificate {
			if err := a.renew(ctx); err != nil {
				a.log.Warn("certificate renewal failed", "err", err)
			}
		}

		timer.Reset(jitter(a.cfg.HeartbeatInterval))
	}
}

func (a *Agent) heartbeat() protocol.Heartbeat {
	depth, bytes := a.spool.Stats()

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	return protocol.Heartbeat{
		DeviceID:      a.id.DeviceID,
		SentAt:        time.Now().UTC(),
		AgentVersion:  a.loop.Version(),
		BundleVersion: a.cache.Version(),
		Mode:          string(a.cfg.Mode),
		Health: protocol.Health{
			UptimeSeconds: int64(time.Since(a.started).Seconds()),
			RSSBytes:      int64(mem.Sys),
			SpoolDepth:    depth,
			SpoolBytes:    bytes,
			Crashes:       a.crashes.Load(),
			// No shim in monitor mode; there is nothing in the kernel to be
			// unhealthy yet.
			ShimHealthy: true,
		},
	}
}

// policyLoop long-polls for new policy.
func (a *Agent) policyLoop(ctx context.Context) {
	backoff := newBackoff()

	for {
		if ctx.Err() != nil {
			return
		}

		signed, err := a.api().Policy(ctx, a.cache.Version())
		switch {
		case errors.Is(err, client.ErrNoNewPolicy):
			// The ordinary outcome. Poll again immediately: the server holds
			// the connection, so this is not a busy loop.
			backoff.reset()
			continue
		case errors.Is(err, client.ErrUnauthorized):
			a.log.Error("control plane rejected our certificate; re-enrollment required")
			return
		case err != nil:
			wait := backoff.next()
			a.log.Debug("policy poll failed", "err", err, "retry_in", wait)
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			continue
		}
		backoff.reset()

		bundle, err := a.cache.Install(signed)
		if err != nil {
			// A bundle that will not install is a serious signal -- a bad
			// signature, a rollback attempt, or a bundle that fails self-test.
			// The agent keeps enforcing what it has.
			a.log.Error("refused policy bundle", "version", signed.Version, "err", err)
			continue
		}
		a.log.Info("installed policy bundle",
			"version", bundle.Version, "policies", len(bundle.Policies))
	}
}

// renew swaps in a fresh certificate and rebuilds the client.
func (a *Agent) renew(ctx context.Context) error {
	renewed, err := a.api().RenewCertificate(ctx, a.id)
	if err != nil {
		return err
	}

	// Persist before switching. If the process dies between the two, the agent
	// restarts holding the new certificate -- which works, because the server
	// recorded it. The reverse order would leave a running agent using a
	// certificate that no longer exists on disk.
	if err := config.SaveIdentity(a.cfg.DataDir, renewed); err != nil {
		return err
	}

	api, err := client.New(a.cfg.ServerURL, renewed, a.cfg.InsecureSkipVerify)
	if err != nil {
		return err
	}

	a.clientMu.Lock()
	a.id, a.client = renewed, api
	a.clientMu.Unlock()

	a.log.Info("certificate renewed")
	return nil
}

func (a *Agent) api() *client.Client {
	a.clientMu.RLock()
	defer a.clientMu.RUnlock()
	return a.client
}

// --- Backoff --------------------------------------------------------------

// backoff is the reconnect schedule from docs/AGENT_PROTOCOL.md §4:
// 1s doubling to 5 minutes, jittered.
type backoff struct {
	current time.Duration
}

func newBackoff() *backoff { return &backoff{} }

func (b *backoff) next() time.Duration {
	const (
		base = time.Second
		max  = 5 * time.Minute
	)
	if b.current == 0 {
		b.current = base
	} else {
		b.current *= 2
		if b.current > max {
			b.current = max
		}
	}
	return jitter(b.current)
}

func (b *backoff) reset() { b.current = 0 }

// jitter spreads retries across a fleet.
//
// Without it, a control plane that comes back after an outage is hit by every
// agent it has at the same instant, and knocks itself over again.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	// ±20%.
	delta := float64(d) * 0.2
	return time.Duration(float64(d) - delta + rand.Float64()*2*delta)
}
