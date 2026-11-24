// Command loadsim simulates a fleet of DSS ONE agents against a control plane:
// each one enrols with a real CSR, then heartbeats, uploads event batches and
// long-polls for policy and commands on the real mTLS agent protocol, at the
// cadence docs/AGENT_PROTOCOL.md section 2 specifies. It is the load half of
// the pilot measurement kit (pilot/README.md); pilot/report is the half that
// watches the server while it runs.
//
// What it is not: an agent. Events are synthetic (fixed shapes, random
// detector hits), health figures in heartbeats are synthetic, and nothing is
// inspected or enforced. It measures what the control plane does with a
// fleet's traffic, not what an endpoint costs.
//
// The enrolment token is read from LOADSIM_ENROLL_TOKEN, never from a flag,
// so it does not land in shell history or a process listing.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

type config struct {
	server        string
	agents        int
	duration      time.Duration
	ramp          time.Duration
	eventsPerHour float64
	heartbeat     time.Duration
	batchInterval time.Duration
	batchMax      int
	longPoll      bool
	insecure      bool
	caFile        string
	sourceIPs     string
	out           string
	runID         string
	agentVersion  string
}

func main() {
	var cfg config
	flag.StringVar(&cfg.server, "server", "", "agent listener base URL, e.g. https://127.0.0.1:8443 (required)")
	flag.IntVar(&cfg.agents, "agents", 50, "number of simulated agents")
	flag.DurationVar(&cfg.duration, "duration", 2*time.Minute, "how long to run after the first agent starts")
	flag.DurationVar(&cfg.ramp, "ramp", 0, "spread agent start-up (enrolment) over this long; 0 = a quarter of -duration, at most 1m")
	flag.Float64Var(&cfg.eventsPerHour, "events-per-hour", 60, "average events each agent generates per hour (Poisson)")
	flag.DurationVar(&cfg.heartbeat, "heartbeat", 60*time.Second, "heartbeat interval, jittered by +/-20% as the agent does")
	flag.DurationVar(&cfg.batchInterval, "batch-interval", 30*time.Second, "upload a batch at least this often when events are waiting")
	flag.IntVar(&cfg.batchMax, "batch-max", 100, "upload as soon as this many events are waiting")
	flag.BoolVar(&cfg.longPoll, "long-poll", true, "hold the policy (5 min) and commands (30 s) long-polls open as an agent does")
	flag.BoolVar(&cfg.insecure, "insecure", false, "do not verify the listener's certificate (local sandbox only)")
	flag.StringVar(&cfg.caFile, "ca", "", "PEM file of the CA that signed the listener's certificate")
	flag.StringVar(&cfg.sourceIPs, "source-ips", "", "loopback range to spread agents over, e.g. 127.0.0.2-127.0.0.254 "+
		"(a local run only: the listener rate-limits enrolment per source address)")
	flag.StringVar(&cfg.out, "out", "", "write the JSON summary here as well as printing it")
	flag.StringVar(&cfg.runID, "run-id", "", "label for machine ids and hostnames; default: random")
	flag.StringVar(&cfg.agentVersion, "agent-version", "loadsim", "agent_version to report")
	flag.Parse()

	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "loadsim:", err)
		os.Exit(1)
	}
}

func run(cfg config) error {
	if cfg.server == "" {
		return errors.New("-server is required")
	}
	token := os.Getenv("LOADSIM_ENROLL_TOKEN")
	if token == "" {
		return errors.New("set LOADSIM_ENROLL_TOKEN to an enrolment token with at least -agents uses")
	}
	if cfg.agents < 1 {
		return errors.New("-agents must be at least 1")
	}
	if cfg.ramp == 0 {
		cfg.ramp = min(cfg.duration/4, time.Minute)
	}
	if cfg.runID == "" {
		cfg.runID = uuid.NewString()[:8]
	}
	sources, err := parseSources(cfg.sourceIPs)
	if err != nil {
		return err
	}
	roots, err := loadRoots(cfg.caFile)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, cfg.duration)
	defer cancel()

	st := newStats()
	started := time.Now()
	fmt.Fprintf(os.Stderr, "loadsim: run %s, %d agents against %s for %s (ramp %s, %.0f events/agent/hour)\n",
		cfg.runID, cfg.agents, cfg.server, cfg.duration, cfg.ramp, cfg.eventsPerHour)

	var wg sync.WaitGroup
	for i := 0; i < cfg.agents; i++ {
		delay := time.Duration(0)
		if cfg.agents > 1 {
			delay = cfg.ramp * time.Duration(i) / time.Duration(cfg.agents)
		}
		var src netip.Addr
		if len(sources) > 0 {
			src = sources[i%len(sources)]
		}
		wg.Add(1)
		go func(i int, delay time.Duration, src netip.Addr) {
			defer wg.Done()
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			a := &agent{cfg: cfg, n: i, token: token, src: src, roots: roots, st: st}
			a.run(ctx)
		}(i, delay, src)
	}
	wg.Wait()

	sum := st.summary(cfg, time.Since(started))
	raw, _ := json.MarshalIndent(sum, "", "  ")
	if cfg.out != "" {
		if err := os.WriteFile(cfg.out, append(raw, '\n'), 0o644); err != nil {
			return err
		}
	}
	printSummary(os.Stdout, sum)
	return nil
}

// --- One simulated agent ----------------------------------------------------

type agent struct {
	cfg   config
	n     int
	token string
	src   netip.Addr
	roots *x509.CertPool
	st    *stats

	deviceID string
	client   *http.Client
}

func (a *agent) transport(cert *tls.Certificate) *http.Transport {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: a.roots, InsecureSkipVerify: a.cfg.insecure} //nolint:gosec // -insecure is opt-in, for a local sandbox
	if cert != nil {
		tlsCfg.Certificates = []tls.Certificate{*cert}
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if a.src.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{IP: a.src.AsSlice()}
	}
	return &http.Transport{
		DialContext:         dialer.DialContext,
		TLSClientConfig:     tlsCfg,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
		// HTTP/1.1, as the agent speaks: internal/agent/client builds its
		// transport with a custom TLS config and no ForceAttemptHTTP2, which
		// leaves Go's client on HTTP/1.1. Timeouts behave differently on the
		// two, so a simulator on HTTP/2 would measure a different server.
		ForceAttemptHTTP2: false,
	}
}

func (a *agent) run(ctx context.Context) {
	if !a.enroll(ctx) {
		return
	}
	a.st.agentsUp.Add(1)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a.heartbeatLoop(ctx) }()
	go func() { defer wg.Done(); a.eventLoop(ctx) }()
	if a.cfg.longPoll {
		wg.Add(2)
		go func() { defer wg.Done(); a.pollLoop(ctx, "policy", "/api/agent/v1/policy?since=0", 6*time.Minute) }()
		go func() { defer wg.Done(); a.pollLoop(ctx, "commands", "/api/agent/v1/commands", time.Minute) }()
	}
	wg.Wait()
}

// enroll exchanges the token for a certificate, retrying a 429 after the
// server's Retry-After (bounded by the run) the way an installer would.
func (a *agent) enroll(ctx context.Context) bool {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		a.st.fail("enroll", err)
		return false
	}
	host := fmt.Sprintf("loadsim-%s-%04d", a.cfg.runID, a.n)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: host}}, key)
	if err != nil {
		a.st.fail("enroll", err)
		return false
	}
	body, _ := json.Marshal(protocol.EnrollRequest{
		EnrollmentToken: a.token, MachineID: host, Hostname: host + ".pilot.example",
		OS: "windows", OSVersion: "10.0.22631", AgentVersion: a.cfg.agentVersion, CSR: csr,
	})
	hc := &http.Client{Timeout: 30 * time.Second, Transport: a.transport(nil)}
	for {
		var out protocol.EnrollResponse
		code, retry, err := a.call(ctx, hc, "enroll", http.MethodPost, "/api/agent/v1/enroll", body, &out)
		if err == nil && code == http.StatusCreated {
			// The certificate arrives DER-encoded, as the agent stores it.
			if _, err := x509.ParseCertificate(out.Certificate); err != nil {
				a.st.fail("enroll", fmt.Errorf("certificate from enrolment does not parse: %w", err))
				return false
			}
			cert := tls.Certificate{Certificate: [][]byte{out.Certificate}, PrivateKey: key}
			a.deviceID = out.DeviceID
			a.client = &http.Client{Timeout: 7 * time.Minute, Transport: a.transport(&cert)}
			return true
		}
		if code != http.StatusTooManyRequests {
			return false
		}
		a.st.enrollThrottled.Add(1)
		if retry <= 0 {
			retry = 30 * time.Second
		}
		select {
		case <-time.After(retry):
		case <-ctx.Done():
			return false
		}
	}
}

func jitter(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + 0.4*mrand.Float64()))
}

func (a *agent) heartbeatLoop(ctx context.Context) {
	start := time.Now()
	// An agent sends its first heartbeat as soon as it is up.
	for wait := time.Duration(0); ; wait = jitter(a.cfg.heartbeat) {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
		hb := protocol.Heartbeat{
			DeviceID: a.deviceID, SentAt: time.Now().UTC(), AgentVersion: a.cfg.agentVersion, Mode: "enforce",
			Health: protocol.Health{
				// Synthetic: a plausible idle agent, so the fleet views have
				// something to show. Not a measurement of anything.
				UptimeSeconds: int64(time.Since(start).Seconds()),
				CPUPercent:    math.Max(0, 0.8+mrand.NormFloat64()*0.4),
				RSSBytes:      int64(55e6 + mrand.NormFloat64()*5e6),
				ShimHealthy:   true, ExtensionOK: true,
			},
		}
		body, _ := json.Marshal(hb)
		_, _, _ = a.call(ctx, a.client, "heartbeat", http.MethodPost, "/api/agent/v1/heartbeat", body, nil)
	}
}

// eventLoop generates events as a Poisson process and uploads them in
// batches: every batchInterval when any are waiting, or at once at batchMax.
func (a *agent) eventLoop(ctx context.Context) {
	if a.cfg.eventsPerHour <= 0 {
		<-ctx.Done()
		return
	}
	meanGap := time.Duration(float64(time.Hour) / a.cfg.eventsPerHour)
	next := time.After(time.Duration(mrand.ExpFloat64() * float64(meanGap)))
	flush := time.NewTicker(a.cfg.batchInterval)
	defer flush.Stop()
	var pending []protocol.Event

	upload := func() {
		if len(pending) == 0 {
			return
		}
		body, _ := json.Marshal(protocol.EventBatch{Events: pending})
		var ack protocol.BatchAck
		// The upload uses a fresh context so an in-flight batch at the end of
		// the run is still delivered and counted.
		upCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		code, _, err := a.call(upCtx, a.client, "events", http.MethodPost, "/api/agent/v1/events", body, &ack)
		cancel()
		a.st.eventsSent.Add(int64(len(pending)))
		if err == nil && code == http.StatusOK {
			a.st.eventsAccepted.Add(int64(len(ack.Accepted)))
			a.st.eventsDuplicate.Add(int64(len(ack.Duplicate)))
			a.st.eventsRejected.Add(int64(len(ack.Rejected)))
			for _, why := range ack.Rejected {
				a.st.reason(why)
			}
			pending = pending[:0]
		}
		// Anything else stays pending and is retried with the next batch, as
		// the agent's spool would.
	}

	for {
		select {
		case <-ctx.Done():
			upload()
			return
		case <-next:
			pending = append(pending, syntheticEvent(a.deviceID, a.cfg.agentVersion))
			a.st.eventsGenerated.Add(1)
			if len(pending) >= a.cfg.batchMax {
				upload()
			}
			next = time.After(time.Duration(mrand.ExpFloat64() * float64(meanGap)))
		case <-flush.C:
			upload()
		}
	}
}

func (a *agent) pollLoop(ctx context.Context, name, path string, timeout time.Duration) {
	for ctx.Err() == nil {
		pctx, cancel := context.WithTimeout(ctx, timeout)
		code, _, err := a.call(pctx, a.client, name, http.MethodGet, path, nil, nil)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil || code >= 400 {
			// Back off as the agent does rather than spinning on an error.
			select {
			case <-time.After(jitter(30 * time.Second)):
			case <-ctx.Done():
				return
			}
		}
	}
}

// call does one request and records its latency and outcome under name. A
// long-poll cancelled by the end of the run is not counted.
func (a *agent) call(ctx context.Context, hc *http.Client, name, method, path string, body []byte, out any) (int, time.Duration, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.cfg.server, "/")+path, rd)
	if err != nil {
		a.st.fail(name, err)
		return 0, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	t0 := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			a.st.fail(name, err)
		}
		return 0, 0, err
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode < 300 {
		err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<20))
	}
	elapsed := time.Since(t0)
	if ctx.Err() != nil && name != "events" {
		return resp.StatusCode, 0, ctx.Err()
	}
	a.st.observe(name, resp.StatusCode, elapsed)
	var retry time.Duration
	if s, convErr := strconv.Atoi(resp.Header.Get("Retry-After")); convErr == nil {
		retry = time.Duration(s) * time.Second
	}
	return resp.StatusCode, retry, err
}

var (
	channels  = []string{"usb", "browser_upload", "clipboard", "print", "email", "cloud_sync", "ai_prompt", "file"}
	detectors = []string{"aadhaar", "pan", "credit_card", "in_bank_account", "email_address", "ifsc"}
)

// syntheticEvent is a plausible event: mostly allowed telemetry, a few
// warnings and blocks (which open incidents), roughly one in four with a
// detector hit. The proportions are an assumption, not a measurement.
func syntheticEvent(deviceID, version string) protocol.Event {
	ch := channels[mrand.IntN(len(channels))]
	verdict := "allow"
	switch r := mrand.Float64(); {
	case r < 0.02:
		verdict = "block"
	case r < 0.07:
		verdict = "warn"
	case r < 0.15:
		verdict = "log"
	}
	ev := protocol.Event{
		Schema: protocol.Schema, EventID: uuid.Must(uuid.NewV7()).String(), DeviceID: deviceID,
		OccurredAt: time.Now().UTC(), SentAt: time.Now().UTC(),
		Channel: ch, Operation: "file_copy",
		Actor: protocol.Actor{User: fmt.Sprintf("PILOT\\user%03d", mrand.IntN(500)), Process: "explorer.exe"},
		Object: protocol.Object{
			Path: fmt.Sprintf(`C:\Users\user\Documents\report-%d.xlsx`, mrand.IntN(10000)),
			Size: int64(1024 + mrand.IntN(5<<20)), SHA256: fmt.Sprintf("%064x", mrand.Uint64()),
		},
		Verdict: protocol.VerdictSummary{Action: verdict, Enforced: verdict == "block"},
		Agent:   protocol.AgentInfo{Version: version, Mode: "enforce"},
	}
	if ch == "usb" {
		ev.Destination = protocol.Destination{Kind: "removable", Volume: "E:"}
	}
	if verdict != "allow" || mrand.Float64() < 0.2 {
		ev.Matches = []protocol.MatchSummary{{Detector: detectors[mrand.IntN(len(detectors))], Count: 1 + mrand.IntN(50), Confidence: 0.9}}
		ev.Classification = protocol.Classification{Label: "CONFIDENTIAL", Confidence: 0.9}
	}
	return ev
}

// --- Measurements ------------------------------------------------------------

type stats struct {
	mu        sync.Mutex
	latencies map[string][]time.Duration
	codes     map[string]map[string]int
	errors    map[string]int
	errSample map[string]string
	reasons   map[string]int

	agentsUp, enrollThrottled                                                    atomic.Int64
	eventsGenerated, eventsSent, eventsAccepted, eventsDuplicate, eventsRejected atomic.Int64
}

func newStats() *stats {
	return &stats{latencies: map[string][]time.Duration{}, codes: map[string]map[string]int{},
		errors: map[string]int{}, errSample: map[string]string{}, reasons: map[string]int{}}
}

func (s *stats) observe(name string, code int, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.latencies[name] = append(s.latencies[name], d)
	if s.codes[name] == nil {
		s.codes[name] = map[string]int{}
	}
	s.codes[name][strconv.Itoa(code)]++
}

func (s *stats) fail(name string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errors[name]++
	if _, ok := s.errSample[name]; !ok {
		s.errSample[name] = err.Error()
	}
}

func (s *stats) reason(why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(why) > 80 {
		why = why[:80]
	}
	s.reasons[why]++
}

type endpointSummary struct {
	Requests int            `json:"requests"`
	Codes    map[string]int `json:"codes"`
	Errors   int            `json:"transport_errors"`
	ErrorEg  string         `json:"transport_error_example,omitempty"`
	P50ms    float64        `json:"p50_ms"`
	P95ms    float64        `json:"p95_ms"`
	P99ms    float64        `json:"p99_ms"`
	MaxMs    float64        `json:"max_ms"`
}

type summary struct {
	Label           string                     `json:"label"`
	RunID           string                     `json:"run_id"`
	Server          string                     `json:"server"`
	AgentsRequested int                        `json:"agents_requested"`
	AgentsEnrolled  int64                      `json:"agents_enrolled"`
	EnrollThrottled int64                      `json:"enroll_429s"`
	DurationSec     float64                    `json:"duration_seconds"`
	EventsPerHour   float64                    `json:"events_per_agent_hour"`
	Generated       int64                      `json:"events_generated"`
	Sent            int64                      `json:"events_sent_including_retries"`
	Accepted        int64                      `json:"events_accepted"`
	Duplicate       int64                      `json:"events_duplicate"`
	Rejected        int64                      `json:"events_rejected"`
	RejectReasons   map[string]int             `json:"reject_reasons,omitempty"`
	AcceptedPerSec  float64                    `json:"events_accepted_per_second"`
	Endpoints       map[string]endpointSummary `json:"endpoints"`
}

func (s *stats) summary(cfg config, elapsed time.Duration) summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := summary{
		Label: "loadsim: synthetic agents, not a pilot measurement",
		RunID: cfg.runID, Server: cfg.server, AgentsRequested: cfg.agents,
		AgentsEnrolled: s.agentsUp.Load(), EnrollThrottled: s.enrollThrottled.Load(),
		DurationSec: elapsed.Seconds(), EventsPerHour: cfg.eventsPerHour,
		Generated: s.eventsGenerated.Load(), Sent: s.eventsSent.Load(), Accepted: s.eventsAccepted.Load(),
		Duplicate: s.eventsDuplicate.Load(), Rejected: s.eventsRejected.Load(), RejectReasons: s.reasons,
		Endpoints: map[string]endpointSummary{},
	}
	out.AcceptedPerSec = float64(out.Accepted) / elapsed.Seconds()
	names := map[string]bool{}
	for n := range s.latencies {
		names[n] = true
	}
	for n := range s.errors {
		names[n] = true
	}
	for n := range names {
		l := append([]time.Duration(nil), s.latencies[n]...)
		sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
		out.Endpoints[n] = endpointSummary{
			Requests: len(l), Codes: s.codes[n], Errors: s.errors[n], ErrorEg: s.errSample[n],
			P50ms: ms(quantile(l, 0.50)), P95ms: ms(quantile(l, 0.95)), P99ms: ms(quantile(l, 0.99)), MaxMs: ms(quantile(l, 1)),
		}
	}
	return out
}

func quantile(sorted []time.Duration, q float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(q*float64(len(sorted)))) - 1
	return sorted[max(0, min(i, len(sorted)-1))]
}

func ms(d time.Duration) float64 { return math.Round(float64(d.Microseconds())/10) / 100 }

func printSummary(w io.Writer, s summary) {
	fmt.Fprintf(w, "%s\n", s.Label)
	fmt.Fprintf(w, "run %s: %d/%d agents enrolled (%d enrolment 429s), %.0f s\n",
		s.RunID, s.AgentsEnrolled, s.AgentsRequested, s.EnrollThrottled, s.DurationSec)
	fmt.Fprintf(w, "events: %d generated, %d accepted, %d duplicate, %d rejected (%.2f accepted/s)\n",
		s.Generated, s.Accepted, s.Duplicate, s.Rejected, s.AcceptedPerSec)
	names := make([]string, 0, len(s.Endpoints))
	for n := range s.Endpoints {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Fprintf(w, "%-10s %8s %9s %9s %9s %9s  %s\n", "endpoint", "requests", "p50 ms", "p95 ms", "p99 ms", "max ms", "status codes / errors")
	for _, n := range names {
		e := s.Endpoints[n]
		codes := make([]string, 0, len(e.Codes))
		for c, k := range e.Codes {
			codes = append(codes, fmt.Sprintf("%s=%d", c, k))
		}
		sort.Strings(codes)
		extra := strings.Join(codes, " ")
		if e.Errors > 0 {
			extra += fmt.Sprintf(" transport_errors=%d (%s)", e.Errors, e.ErrorEg)
		}
		fmt.Fprintf(w, "%-10s %8d %9.1f %9.1f %9.1f %9.1f  %s\n", n, e.Requests, e.P50ms, e.P95ms, e.P99ms, e.MaxMs, extra)
	}
}

// --- Setup helpers -------------------------------------------------------------

// parseSources reads "127.0.0.2-127.0.0.254". Only loopback addresses are
// accepted: spreading sources is for a local sandbox, where every simulated
// agent would otherwise share one address and the listener's per-address
// enrolment throttle, not the server, would be what the run measures.
func parseSources(spec string) ([]netip.Addr, error) {
	if spec == "" {
		return nil, nil
	}
	lo, hi, ok := strings.Cut(spec, "-")
	if !ok {
		hi = lo
	}
	from, err := netip.ParseAddr(strings.TrimSpace(lo))
	if err != nil {
		return nil, fmt.Errorf("-source-ips: %w", err)
	}
	to, err := netip.ParseAddr(strings.TrimSpace(hi))
	if err != nil {
		return nil, fmt.Errorf("-source-ips: %w", err)
	}
	if !from.Is4() || !to.Is4() || !from.IsLoopback() || !to.IsLoopback() || to.Less(from) {
		return nil, errors.New("-source-ips must be an ascending IPv4 loopback range, e.g. 127.0.0.2-127.0.0.254")
	}
	var out []netip.Addr
	for a := from; ; a = a.Next() {
		out = append(out, a)
		if a == to || len(out) >= 65536 {
			break
		}
	}
	return out, nil
}

func loadRoots(file string) (*x509.CertPool, error) {
	if file == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("-ca %s holds no PEM certificates", file)
	}
	return pool, nil
}
