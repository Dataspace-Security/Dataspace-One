// Command report watches a DSS ONE control plane for a window and writes a
// one-page summary: server CPU and memory, ingest latency (p50/p95) from the
// server's own histograms, event ingest delay from the events table, database
// growth, and error rates. It is the measuring half of the pilot kit
// (pilot/README.md); run it beside pilot/loadsim, or alone against a real
// pilot.
//
// Sources, all optional except the metrics endpoint:
//
//	-metrics URL   the server's -metrics-addr endpoint, scraped at the start
//	               and the end; every rate and latency is the difference.
//	-pid N         the server process (Linux /proc), sampled every -interval
//	               for CPU and resident memory.
//	PILOT_DB_URL   (environment, never a flag: it carries a password) a
//	               read-only connection that can see every tenant's rows (the
//	               superuser, dlp_system, or a replica) for database size,
//	               events stored in the window and their ingest delay.
//	-loadsim FILE  pilot/loadsim's JSON summary, to quote the client's view.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
)

type config struct {
	metricsURL string
	pid        int
	interval   time.Duration
	duration   time.Duration
	loadsim    string
	label      string
	out        string
}

func main() {
	var cfg config
	flag.StringVar(&cfg.metricsURL, "metrics", "", "Prometheus endpoint of the server, e.g. http://127.0.0.1:9090/metrics (required)")
	flag.IntVar(&cfg.pid, "pid", 0, "server process id to sample for CPU and memory (Linux)")
	flag.DurationVar(&cfg.interval, "interval", 5*time.Second, "sampling interval")
	flag.DurationVar(&cfg.duration, "duration", 0, "stop after this long; 0 runs until interrupted")
	flag.StringVar(&cfg.loadsim, "loadsim", "", "pilot/loadsim JSON summary to include (read at the end)")
	flag.StringVar(&cfg.label, "label", "", "what this run is, printed at the top, e.g. \"local sandbox, 50 simulated agents\" (required)")
	flag.StringVar(&cfg.out, "out", "", "also write the report to this file")
	flag.Parse()
	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "report:", err)
		os.Exit(1)
	}
}

type procSample struct {
	at    time.Time
	ticks uint64 // utime + stime
	rss   int64
}

type dbSnapshot struct {
	size    int64
	events  int64
	devices int64
}

func run(cfg config) error {
	if cfg.metricsURL == "" || cfg.label == "" {
		return errors.New("-metrics and -label are required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.duration)
		defer cancel()
	}

	var db *pgx.Conn
	if u := os.Getenv("PILOT_DB_URL"); u != "" {
		c, err := pgx.Connect(context.Background(), u)
		if err != nil {
			return fmt.Errorf("connect PILOT_DB_URL: %w", err)
		}
		defer c.Close(context.Background())
		db = c
	}

	start := time.Now()
	m0, err := scrape(cfg.metricsURL)
	if err != nil {
		return fmt.Errorf("first scrape: %w", err)
	}
	var d0 dbSnapshot
	if db != nil {
		if d0, err = snapshot(context.Background(), db, start); err != nil {
			return err
		}
	}
	var procs []procSample
	sample := func() {
		if cfg.pid > 0 {
			if p, err := readProc(cfg.pid); err == nil {
				procs = append(procs, p)
			}
		}
	}
	sample()
	fmt.Fprintf(os.Stderr, "report: watching %s every %s; Ctrl-C to finish\n", cfg.metricsURL, cfg.interval)
	tick := time.NewTicker(cfg.interval)
	defer tick.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-tick.C:
			sample()
		}
	}
	sample()
	end := time.Now()
	m1, err := scrape(cfg.metricsURL)
	if err != nil {
		return fmt.Errorf("last scrape: %w", err)
	}

	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	w("# Pilot measurement report\n\n")
	w("**%s**\n\n", cfg.label)
	w("Window: %s to %s (%s).\n\n", start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339), end.Sub(start).Round(time.Second))

	// Server process.
	w("## Server process\n\n")
	if len(procs) >= 2 {
		cpu := cpuSeries(procs)
		rss := make([]float64, len(procs))
		for i, p := range procs {
			rss[i] = float64(p.rss) / (1 << 20)
		}
		sorted := append([]float64(nil), cpu...)
		sort.Float64s(sorted)
		w("| | mean | p95 | max |\n|---|---|---|---|\n")
		w("| CPU (%% of one core) | %.1f | %.1f | %.1f |\n", mean(cpu), pct(sorted, 0.95), pct(sorted, 1))
		sortedRSS := append([]float64(nil), rss...)
		sort.Float64s(sortedRSS)
		w("| Resident memory (MiB) | %.0f | %.0f | %.0f |\n\n", mean(rss), pct(sortedRSS, 0.95), pct(sortedRSS, 1))
		w("%d samples of pid %d. Start RSS %.0f MiB, end RSS %.0f MiB.\n\n", len(procs), cfg.pid, rss[0], rss[len(rss)-1])
	} else {
		w("Not sampled (no -pid, or the process could not be read).\n\n")
	}

	// Latency from the server's histograms.
	w("## Request latency at the server\n\n")
	w("From `dssone_http_request_duration_seconds`, the difference between the first and last scrape; quantiles are interpolated within histogram buckets (edges 5, 10, 25, 50, 100, 250, 500 ms, 1, 2.5, 5, 10 s), so they are bucket-accurate, not exact.\n\n")
	w("| listener | route | requests | p50 ms | p95 ms | p99 ms |\n|---|---|---|---|---|---|\n")
	for _, h := range histDeltas(m0, m1) {
		if h.count == 0 {
			continue
		}
		route := "`" + h.labels["route"] + "`"
		if longPoll[h.labels["route"]] {
			route += " (long-poll: the server holds it open, so this is hold time)"
		}
		w("| %s | %s | %.0f | %s | %s | %s |\n", h.labels["listener"], route, h.count,
			fmtMs(h.quantile(0.5)), fmtMs(h.quantile(0.95)), fmtMs(h.quantile(0.99)))
	}
	w("\n")

	// Errors and outcomes.
	w("## Errors and event outcomes\n\n")
	reqs := counterDeltas(m0, m1, "dssone_http_requests_total")
	byClass := map[string]map[string]float64{}
	for _, c := range reqs {
		l := c.labels["listener"]
		if byClass[l] == nil {
			byClass[l] = map[string]float64{}
		}
		byClass[l][c.labels["status"]] += c.value
	}
	w("| listener | requests | 2xx | 4xx | 5xx | 5xx rate |\n|---|---|---|---|---|---|\n")
	for _, l := range sortedKeys(byClass) {
		cl := byClass[l]
		total := cl["2xx"] + cl["3xx"] + cl["4xx"] + cl["5xx"]
		if total == 0 {
			continue
		}
		rate := 0.0
		if total > 0 {
			rate = cl["5xx"] / total * 100
		}
		w("| %s | %.0f | %.0f | %.0f | %.0f | %.3f%% |\n", l, total, cl["2xx"], cl["4xx"], cl["5xx"], rate)
	}
	w("\n")
	if four := detail4xx(reqs); four != "" {
		w("4xx by route: %s.\n\n", four)
	}
	outcomes := map[string]float64{}
	for _, c := range counterDeltas(m0, m1, "dssone_events_total") {
		outcomes[c.labels["outcome"]] += c.value
	}
	secs := end.Sub(start).Seconds()
	w("Events: %.0f accepted (%.1f/s), %.0f duplicate, %.0f rejected.", outcomes["accepted"], outcomes["accepted"]/secs, outcomes["duplicate"], outcomes["rejected"])
	w(" Throttled batches: %.0f. Backpressured batches: %.0f. Enrolments: %.0f.\n\n",
		sumCounter(m0, m1, "dssone_ingest_throttled_total"), sumCounter(m0, m1, "dssone_ingest_backpressure_total"),
		sumCounter(m0, m1, "dssone_enrollments_total"))
	if waits := sumCounter(m0, m1, "dssone_db_pool_acquire_waits_total"); waits > 0 {
		w("Database pool: %.0f acquires had to wait for a connection.\n\n", waits)
	}

	// Database.
	w("## Database\n\n")
	if db != nil {
		d1, err := snapshot(context.Background(), db, start)
		if err != nil {
			return err
		}
		growth := float64(d1.size-d0.size) / (1 << 20)
		w("Size: %.1f MiB to %.1f MiB (%+.1f MiB, %+.1f MiB/hour at this rate).\n\n",
			float64(d0.size)/(1<<20), float64(d1.size)/(1<<20), growth, growth/end.Sub(start).Hours())
		w("Events stored in the window: %d. Devices that checked in during it: %d.\n\n", d1.events, d1.devices)
		if d1.events > 0 {
			bytesPerEvent := float64(d1.size-d0.size) / float64(d1.events)
			w("Growth per stored event: %.0f bytes (all tables and indexes, so it includes incidents and audit rows the events caused; short windows are noisy because Postgres grows files in steps).\n\n", bytesPerEvent)
		}
		q, err := ingestDelay(context.Background(), db, start, end)
		if err != nil {
			return err
		}
		if q != nil {
			w("Ingest delay (`received_at - occurred_at` of events stored in the window): p50 %.1f s, p95 %.1f s, p99 %.1f s, max %.1f s. This includes the agent's own batching (up to 30 s by protocol) and is the number the SLO's ingest-delay target is measured on.\n\n", q[0], q[1], q[2], q[3])
		}
	} else {
		w("Not measured (PILOT_DB_URL not set).\n\n")
	}

	if cfg.loadsim != "" {
		raw, err := os.ReadFile(cfg.loadsim)
		if err != nil {
			return err
		}
		var ls struct {
			Label           string  `json:"label"`
			AgentsRequested int     `json:"agents_requested"`
			AgentsEnrolled  int     `json:"agents_enrolled"`
			Enroll429       int     `json:"enroll_429s"`
			EventsPerHour   float64 `json:"events_per_agent_hour"`
			Accepted        int     `json:"events_accepted"`
			Rejected        int     `json:"events_rejected"`
			Endpoints       map[string]struct {
				Requests int            `json:"requests"`
				Codes    map[string]int `json:"codes"`
				Errors   int            `json:"transport_errors"`
				P50      float64        `json:"p50_ms"`
				P95      float64        `json:"p95_ms"`
				P99      float64        `json:"p99_ms"`
			} `json:"endpoints"`
		}
		if err := json.Unmarshal(raw, &ls); err != nil {
			return fmt.Errorf("-loadsim: %w", err)
		}
		w("## Client view (pilot/loadsim)\n\n")
		w("%s. %d of %d agents enrolled (%d enrolment 429s), %.0f events per agent-hour, %d events accepted, %d rejected.\n\n",
			ls.Label, ls.AgentsEnrolled, ls.AgentsRequested, ls.Enroll429, ls.EventsPerHour, ls.Accepted, ls.Rejected)
		w("| call | requests | p50 ms | p95 ms | p99 ms | non-2xx | transport errors |\n|---|---|---|---|---|---|---|\n")
		for _, n := range sortedKeys(ls.Endpoints) {
			e := ls.Endpoints[n]
			bad := 0
			for code, k := range e.Codes {
				if !strings.HasPrefix(code, "2") {
					bad += k
				}
			}
			w("| %s | %d | %.1f | %.1f | %.1f | %d | %d |\n", n, e.Requests, e.P50, e.P95, e.P99, bad, e.Errors)
		}
		w("\nLong-polls (`policy`, `commands`) are held open by the server by design; their latency is the hold time, not slowness.\n\n")
	}

	report := b.String()
	fmt.Print(report)
	if cfg.out != "" {
		return os.WriteFile(cfg.out, []byte(report), 0o644)
	}
	return nil
}

// --- /proc ---------------------------------------------------------------------

const clockTicks = 100 // USER_HZ on every Linux this runs on

func readProc(pid int) (procSample, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procSample{}, err
	}
	// Fields after the parenthesised command name, which may hold spaces.
	s := string(raw)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(f) < 22 {
		return procSample{}, errors.New("short /proc stat")
	}
	utime, _ := strconv.ParseUint(f[11], 10, 64)
	stime, _ := strconv.ParseUint(f[12], 10, 64)
	rssPages, _ := strconv.ParseInt(f[21], 10, 64)
	return procSample{at: time.Now(), ticks: utime + stime, rss: rssPages * int64(os.Getpagesize())}, nil
}

func cpuSeries(p []procSample) []float64 {
	out := make([]float64, 0, len(p)-1)
	for i := 1; i < len(p); i++ {
		dt := p[i].at.Sub(p[i-1].at).Seconds()
		if dt <= 0 {
			continue
		}
		out = append(out, float64(p[i].ticks-p[i-1].ticks)/clockTicks/dt*100)
	}
	return out
}

// --- Prometheus text ------------------------------------------------------------

type series struct {
	name   string
	labels map[string]string
	value  float64
}

func scrape(url string) ([]series, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", url, resp.Status)
	}
	return parseMetrics(resp.Body)
}

func parseMetrics(r io.Reader) ([]series, error) {
	var out []series
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var s series
		rest := line
		if i := strings.IndexByte(line, '{'); i >= 0 {
			j := strings.LastIndexByte(line, '}')
			if j < i {
				continue
			}
			s.name, s.labels, rest = line[:i], parseLabels(line[i+1:j]), strings.TrimSpace(line[j+1:])
		} else {
			name, val, _ := strings.Cut(line, " ")
			s.name, s.labels, rest = name, map[string]string{}, val
		}
		v, err := strconv.ParseFloat(strings.Fields(rest)[0], 64)
		if err != nil {
			continue
		}
		s.value = v
		out = append(out, s)
	}
	return out, sc.Err()
}

func parseLabels(s string) map[string]string {
	out := map[string]string{}
	for len(s) > 0 {
		eq := strings.IndexByte(s, '=')
		if eq < 0 || eq+1 >= len(s) || s[eq+1] != '"' {
			break
		}
		key := strings.TrimSpace(strings.TrimPrefix(s[:eq], ","))
		var val strings.Builder
		i := eq + 2
		for ; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				val.WriteByte(s[i])
				continue
			}
			if s[i] == '"' {
				break
			}
			val.WriteByte(s[i])
		}
		out[key] = val.String()
		s = s[min(i+1, len(s)):]
	}
	return out
}

func key(name string, labels map[string]string, skip string) string {
	keys := make([]string, 0, len(labels))
	for k := range labels {
		if k != skip {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(name)
	for _, k := range keys {
		b.WriteString("|" + k + "=" + labels[k])
	}
	return b.String()
}

func counterDeltas(m0, m1 []series, name string) []series {
	before := map[string]float64{}
	for _, s := range m0 {
		if s.name == name {
			before[key(name, s.labels, "")] = s.value
		}
	}
	var out []series
	for _, s := range m1 {
		if s.name == name {
			d := s.value - before[key(name, s.labels, "")]
			if d < 0 { // process restarted: count from zero
				d = s.value
			}
			out = append(out, series{name: name, labels: s.labels, value: d})
		}
	}
	return out
}

func sumCounter(m0, m1 []series, name string) float64 {
	total := 0.0
	for _, s := range counterDeltas(m0, m1, name) {
		total += s.value
	}
	return total
}

func detail4xx(reqs []series) string {
	var parts []string
	for _, s := range reqs {
		if s.labels["status"] == "4xx" && s.value > 0 {
			parts = append(parts, fmt.Sprintf("%s `%s %s` %.0f", s.labels["listener"], s.labels["method"], s.labels["route"], s.value))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}

// longPoll routes are held open by the server until there is news or a
// timeout, so their duration is not a latency.
var longPoll = map[string]bool{"/api/agent/v1/policy": true, "/api/agent/v1/commands": true}

type histDelta struct {
	labels  map[string]string
	bounds  []float64 // ascending, +Inf last
	buckets []float64 // cumulative counts
	count   float64
}

// quantile interpolates linearly inside the bucket the rank falls in, as
// Prometheus's histogram_quantile does. Returns seconds; +Inf when the rank
// is in the overflow bucket.
func (h histDelta) quantile(q float64) float64 {
	if h.count == 0 {
		return math.NaN()
	}
	rank := q * h.count
	prevBound, prevCount := 0.0, 0.0
	for i, b := range h.bounds {
		if h.buckets[i] >= rank {
			if math.IsInf(b, 1) {
				return math.Inf(1)
			}
			inBucket := h.buckets[i] - prevCount
			if inBucket <= 0 {
				return b
			}
			return prevBound + (b-prevBound)*(rank-prevCount)/inBucket
		}
		prevBound, prevCount = b, h.buckets[i]
	}
	return math.Inf(1)
}

func histDeltas(m0, m1 []series) []histDelta {
	const name = "dssone_http_request_duration_seconds"
	before := map[string]float64{}
	for _, s := range m0 {
		if s.name == name+"_bucket" || s.name == name+"_count" {
			before[key(s.name, s.labels, "")] = s.value
		}
	}
	byKey := map[string]*histDelta{}
	for _, s := range m1 {
		if s.name != name+"_bucket" && s.name != name+"_count" {
			continue
		}
		k := key(name, s.labels, "le")
		h := byKey[k]
		if h == nil {
			labels := map[string]string{}
			for lk, lv := range s.labels {
				if lk != "le" {
					labels[lk] = lv
				}
			}
			h = &histDelta{labels: labels}
			byKey[k] = h
		}
		d := s.value - before[key(s.name, s.labels, "")]
		if d < 0 {
			d = s.value
		}
		if s.name == name+"_count" {
			h.count = d
			continue
		}
		le, err := strconv.ParseFloat(s.labels["le"], 64)
		if s.labels["le"] == "+Inf" {
			le, err = math.Inf(1), nil
		}
		if err != nil {
			continue
		}
		h.bounds = append(h.bounds, le)
		h.buckets = append(h.buckets, d)
	}
	out := make([]histDelta, 0, len(byKey))
	for _, h := range byKey {
		idx := make([]int, len(h.bounds))
		for i := range idx {
			idx[i] = i
		}
		sort.Slice(idx, func(a, b int) bool { return h.bounds[idx[a]] < h.bounds[idx[b]] })
		bounds, buckets := make([]float64, len(idx)), make([]float64, len(idx))
		for i, j := range idx {
			bounds[i], buckets[i] = h.bounds[j], h.buckets[j]
		}
		h.bounds, h.buckets = bounds, buckets
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].labels["listener"] != out[j].labels["listener"] {
			return out[i].labels["listener"] < out[j].labels["listener"]
		}
		return out[i].labels["route"] < out[j].labels["route"]
	})
	return out
}

func fmtMs(sec float64) string {
	switch {
	case math.IsNaN(sec):
		return "-"
	case math.IsInf(sec, 1):
		return "> 10000"
	default:
		return strconv.FormatFloat(sec*1000, 'f', 1, 64)
	}
}

// --- Database ----------------------------------------------------------------------

func snapshot(ctx context.Context, db *pgx.Conn, since time.Time) (dbSnapshot, error) {
	var s dbSnapshot
	err := db.QueryRow(ctx, `
		select pg_database_size(current_database()),
		       (select count(*) from events where received_at >= $1),
		       (select count(*) from devices where last_seen_at >= $1)`, since).Scan(&s.size, &s.events, &s.devices)
	if err != nil {
		return s, fmt.Errorf("database snapshot (does PILOT_DB_URL see every tenant's rows?): %w", err)
	}
	return s, nil
}

func ingestDelay(ctx context.Context, db *pgx.Conn, from, to time.Time) ([]float64, error) {
	var n int64
	var q []float64
	err := db.QueryRow(ctx, `
		select count(*),
		       coalesce(percentile_cont(array[0.5, 0.95, 0.99, 1.0]) within group
		         (order by extract(epoch from received_at - occurred_at)), array[]::float8[])
		from events where received_at between $1 and $2`, from, to).Scan(&n, &q)
	if err != nil {
		return nil, err
	}
	if n == 0 || len(q) != 4 {
		return nil, nil
	}
	return q, nil
}

// --- small helpers -------------------------------------------------------------------

func mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	t := 0.0
	for _, x := range v {
		t += x
	}
	return t / float64(len(v))
}

func pct(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(q*float64(len(sorted)))) - 1
	return sorted[max(0, min(i, len(sorted)-1))]
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
