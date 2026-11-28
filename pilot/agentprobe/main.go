// Command agentprobe records an agent's CPU and memory over time.
//
// Two ways, for the two places a pilot can look from:
//
//	fleet  (default) Reads the health every agent already reports in its
//	       heartbeat (cpu_percent, rss_bytes; docs/AGENT_PROTOCOL.md section 2)
//	       from the devices table, every -interval, and keeps a row only when a
//	       device's health_reported_at moved, so each row is one real
//	       heartbeat. Needs PILOT_DB_URL (environment, never a flag): a
//	       read-only connection that sees every tenant's rows (the superuser,
//	       dlp_system, or a replica). Nothing is installed on devices.
//	local  -pid N samples one process on this machine from /proc (Linux) as a
//	       cross-check of what the agent says about itself.
//
// Both write CSV (to -out, or stdout) and finish with a per-device summary of
// CPU and RSS percentiles on stderr.
package main

import (
	"context"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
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
	interval time.Duration
	duration time.Duration
	device   string
	pid      int
	out      string
}

func main() {
	var cfg config
	flag.DurationVar(&cfg.interval, "interval", 30*time.Second, "how often to look (fleet: well under the 60 s heartbeat)")
	flag.DurationVar(&cfg.duration, "duration", 0, "stop after this long; 0 runs until interrupted")
	flag.StringVar(&cfg.device, "device", "", "fleet mode: only this device (id, hostname, or a hostname prefix ending in *)")
	flag.IntVar(&cfg.pid, "pid", 0, "local mode: sample this process from /proc instead of reading heartbeats")
	flag.StringVar(&cfg.out, "out", "", "CSV file to write (default stdout)")
	flag.Parse()
	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "agentprobe:", err)
		os.Exit(1)
	}
}

type row struct {
	at       time.Time
	device   string
	hostname string
	cpu      float64
	rss      int64
}

func run(cfg config) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.duration)
		defer cancel()
	}

	var w io.Writer = os.Stdout
	if cfg.out != "" {
		f, err := os.Create(cfg.out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	out := csv.NewWriter(w)
	defer out.Flush()
	_ = out.Write([]string{"time", "device_id", "hostname", "cpu_percent", "rss_bytes", "source"})

	var rows []row
	emit := func(r row, source string) {
		rows = append(rows, r)
		_ = out.Write([]string{r.at.UTC().Format(time.RFC3339), r.device, r.hostname,
			strconv.FormatFloat(r.cpu, 'f', 2, 64), strconv.FormatInt(r.rss, 10), source})
		out.Flush()
	}

	var sample func(context.Context) error
	if cfg.pid > 0 {
		sample = localSampler(cfg.pid, emit)
	} else {
		u := os.Getenv("PILOT_DB_URL")
		if u == "" {
			return errors.New("fleet mode needs PILOT_DB_URL; for one local process use -pid")
		}
		db, err := pgx.Connect(ctx, u)
		if err != nil {
			return fmt.Errorf("connect PILOT_DB_URL: %w", err)
		}
		defer db.Close(context.Background())
		sample = fleetSampler(db, cfg.device, emit)
	}

	tick := time.NewTicker(cfg.interval)
	defer tick.Stop()
	for {
		if err := sample(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "agentprobe: sample:", err)
		}
		select {
		case <-ctx.Done():
			summarise(os.Stderr, rows)
			return nil
		case <-tick.C:
		}
	}
}

// fleetSampler reads the newest heartbeat health of every live device and
// emits the ones that changed since the last look.
func fleetSampler(db *pgx.Conn, device string, emit func(row, string)) func(context.Context) error {
	last := map[string]time.Time{}
	where := "retired_at is null and health_reported_at is not null"
	var arg any
	switch {
	case device == "":
	case strings.HasSuffix(device, "*"):
		where += " and hostname like $1"
		arg = strings.TrimSuffix(device, "*") + "%"
	default:
		where += " and (id::text = $1 or hostname = $1)"
		arg = device
	}
	query := `select id::text, hostname, health_reported_at, coalesce(health_cpu_percent, 0), coalesce(health_rss_bytes, 0)
		from devices where ` + where
	return func(ctx context.Context) error {
		var args []any
		if arg != nil {
			args = append(args, arg)
		}
		rs, err := db.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r row
			if err := rs.Scan(&r.device, &r.hostname, &r.at, &r.cpu, &r.rss); err != nil {
				return err
			}
			if r.at.Equal(last[r.device]) {
				continue
			}
			last[r.device] = r.at
			emit(r, "heartbeat")
		}
		return rs.Err()
	}
}

// localSampler samples a process's CPU (percent of one core since the last
// look) and resident memory from /proc.
func localSampler(pid int, emit func(row, string)) func(context.Context) error {
	host, _ := os.Hostname()
	var prevTicks uint64
	var prevAt time.Time
	return func(context.Context) error {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			return fmt.Errorf("pid %d: %w (local mode reads /proc, so it runs on Linux only)", pid, err)
		}
		s := string(raw)
		f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		if len(f) < 22 {
			return errors.New("short /proc stat")
		}
		utime, _ := strconv.ParseUint(f[11], 10, 64)
		stime, _ := strconv.ParseUint(f[12], 10, 64)
		rssPages, _ := strconv.ParseInt(f[21], 10, 64)
		now, ticks := time.Now(), utime+stime
		if !prevAt.IsZero() {
			cpu := float64(ticks-prevTicks) / 100 / now.Sub(prevAt).Seconds() * 100
			emit(row{at: now, device: "pid-" + strconv.Itoa(pid), hostname: host, cpu: cpu,
				rss: rssPages * int64(os.Getpagesize())}, "proc")
		}
		prevTicks, prevAt = ticks, now
		return nil
	}
}

func summarise(w io.Writer, rows []row) {
	by := map[string][]row{}
	for _, r := range rows {
		by[r.device] = append(by[r.device], r)
	}
	if len(by) == 0 {
		fmt.Fprintln(w, "agentprobe: no samples")
		return
	}
	var allCPU, allRSS []float64
	fmt.Fprintf(w, "%-38s %-28s %7s %8s %8s %8s %9s %9s %9s\n", "device", "hostname", "samples",
		"cpu p50", "cpu p95", "cpu max", "rss p50", "rss p95", "rss max")
	ids := make([]string, 0, len(by))
	for id := range by {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		var cpu, rss []float64
		for _, r := range by[id] {
			cpu = append(cpu, r.cpu)
			rss = append(rss, float64(r.rss)/(1<<20))
		}
		allCPU, allRSS = append(allCPU, cpu...), append(allRSS, rss...)
		sort.Float64s(cpu)
		sort.Float64s(rss)
		fmt.Fprintf(w, "%-38s %-28.28s %7d %7.2f%% %7.2f%% %7.2f%% %6.0f MiB %6.0f MiB %6.0f MiB\n", id, by[id][0].hostname,
			len(cpu), q(cpu, .5), q(cpu, .95), q(cpu, 1), q(rss, .5), q(rss, .95), q(rss, 1))
	}
	sort.Float64s(allCPU)
	sort.Float64s(allRSS)
	fmt.Fprintf(w, "fleet: %d devices, %d samples; cpu p50 %.2f%% p95 %.2f%% max %.2f%%; rss p50 %.0f MiB p95 %.0f MiB max %.0f MiB\n",
		len(by), len(allCPU), q(allCPU, .5), q(allCPU, .95), q(allCPU, 1), q(allRSS, .5), q(allRSS, .95), q(allRSS, 1))
}

func q(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(p*float64(len(sorted)))) - 1
	return sorted[max(0, min(i, len(sorted)-1))]
}
