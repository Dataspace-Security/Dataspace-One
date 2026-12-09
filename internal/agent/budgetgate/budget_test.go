package budgetgate

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/agent/decision"
	"github.com/dataspace-security/dssone/internal/agent/discovery"
	"github.com/dataspace-security/dssone/internal/agent/procstat"
	"github.com/dataspace-security/dssone/internal/agent/spool"
	"github.com/dataspace-security/dssone/internal/agent/throttle"
	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// PRD Part L budgets, measured by the operating system on this test process,
// which runs the agent's own decision loop, spool and discovery scanner with
// the agent's own process settings (two cores, 170 MB soft memory limit:
// cmd/dssone-agent/budget.go).
//
//   - steady state: under 2% of one core while the agent handles an ordinary
//     trickle of activity -- here four decisions a second, each a paste or a
//     small file, each spooled encrypted to disk. That is several times what
//     an office laptop produces; the heartbeat, policy poll and uploads add a
//     request every few seconds at most and are not modelled.
//   - scanning: under 15% of one core while the discovery scan runs, paced by
//     its duty cycle (throttle.DefaultScanShare, 10%) over a tree of
//     documents and customer extracts, at background priority.
//   - memory: resident set under 200 MB throughout.
//
// Tolerances: none on the budgets themselves; they are the PRD's figures. The
// measurement is CPU time from getrusage / GetProcessTimes divided by wall
// time, which on a loaded CI runner only ever reads lower than an idle one
// (a busy machine gives the process less CPU, not more), so the gate does not
// flake on contention. Reference, 2026-12-09, 16-core development machine at
// two cores: steady state about 0.8%, scan about 11%, peak RSS about 20 MB
// (the test process; a running agent adds its collectors and caches, which
// its heartbeat's rss_bytes reports from the field).
const (
	steadyBudget = 0.02
	scanBudget   = 0.15
	rssBudget    = 200 << 20

	steadyFor  = 8 * time.Second
	steadyRate = 4 // decisions a second
	scanFor    = 12 * time.Second
)

func TestAgentResourceBudget(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("the resource gate takes twenty seconds and is meaningless under the race detector; its own CI step runs it")
	}
	if _, err := procstat.Self(); err != nil {
		t.Skip("process CPU time is not readable here:", err)
	}
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(170 << 20))
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))

	peak := watchRSS(t)
	defer peak.stop()

	t.Run("steady", func(t *testing.T) { steadyState(t) })
	t.Run("scan", func(t *testing.T) { scanning(t) })

	if p := peak.stop(); p > 0 {
		t.Logf("peak resident memory %d MB (budget %d MB)", p>>20, rssBudget>>20)
		if p > rssBudget {
			t.Errorf("peak resident memory %d MB, PRD budget %d MB", p>>20, rssBudget>>20)
		}
	} else {
		t.Log("resident memory is not readable on this platform; RSS not gated")
	}
}

// cpuShare runs fn and returns the share of one core the process used.
func cpuShare(t *testing.T, fn func()) float64 {
	t.Helper()
	runtime.GC()
	before, err := procstat.Self()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	fn()
	after, err := procstat.Self()
	if err != nil {
		t.Fatal(err)
	}
	return float64(after.CPU-before.CPU) / float64(time.Since(start))
}

func steadyState(t *testing.T) {
	aadhaar := synthAadhaar(t)
	dir := t.TempDir()
	sp, err := spool.Open(spool.Options{Dir: filepath.Join(dir, "spool"), Cipher: testCipher(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	loop := decision.New(staticBundle{blockAadhaar()}, decision.Options{
		AgentVersion: "budget", DeviceID: "dev-1", DefaultUser: "user@example.test",
		Now: func() time.Time { return time.Now().UTC() },
	})
	doc := filepath.Join(dir, "minutes.txt")
	body := strings.Repeat("Minutes of the weekly operations review; actions are listed at the end. ", 200)
	if err := os.WriteFile(doc, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	paste := "Please refund the customer, Aadhaar " + aadhaar + ", before Friday."
	observations := []collector.Observation{
		{Channel: collector.ChannelClipboard, Operation: collector.OpCopyOut, Inline: []byte(paste),
			Destination: collector.Destination{Kind: "external"}},
		{Channel: collector.ChannelFile, Operation: collector.OpCreate,
			Object: collector.Object{Path: doc, Size: int64(len(body))}},
	}
	tick := time.NewTicker(time.Second / steadyRate)
	defer tick.Stop()
	n := 0
	share := cpuShare(t, func() {
		end := time.Now().Add(steadyFor)
		for time.Now().Before(end) {
			<-tick.C
			o := observations[n%len(observations)]
			o.OccurredAt = time.Now().UTC()
			res, err := loop.Evaluate(o)
			if err != nil {
				t.Fatal(err)
			}
			if err := sp.Append(res.Event); err != nil {
				t.Fatal(err)
			}
			n++
		}
	})
	t.Logf("steady state: %d decisions in %v used %.2f%% of a core (budget %.0f%%)", n, steadyFor, share*100, steadyBudget*100)
	if share > steadyBudget {
		t.Errorf("steady-state CPU %.2f%% of a core, PRD budget %.0f%%", share*100, steadyBudget*100)
	}
}

func scanning(t *testing.T) {
	root := t.TempDir()
	aadhaar := synthAadhaar(t)
	// About 24 MB: far more than the scan can finish in scanFor at its pace,
	// so the whole window is spent scanning.
	for i := 0; i < 60; i++ {
		var b strings.Builder
		if i%3 == 0 {
			b.WriteString("customer_id,name,city,aadhaar,balance\n")
			for j := 0; b.Len() < 256<<10; j++ {
				fmt.Fprintf(&b, "C%06d,A Sharma,Pune,%s,%d.00\n", j, aadhaar, 1000+j)
			}
		} else {
			for b.Len() < 512<<10 {
				b.WriteString("The quarterly plan covers hiring, travel and the office move. ")
			}
		}
		sub := filepath.Join(root, fmt.Sprintf("dir%02d", i%6))
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("f%03d.csv", i)), []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var pub countingPublisher
	sc := discovery.New(discovery.Options{
		Roots: []string{root}, DataDir: t.TempDir(), DeviceID: "dev-1",
		Publisher: &pub, Log: slog.New(slog.DiscardHandler),
		Pace:       throttle.NewLimiter(throttle.DefaultScanShare).Pace,
		Background: throttle.RunInBackground,
		BatchSize:  10,
	})
	share := cpuShare(t, func() {
		ctx, cancel := context.WithTimeout(context.Background(), scanFor)
		defer cancel()
		_ = sc.ScanOnce(ctx)
	})
	st := sc.Stats()
	t.Logf("scan: %d files, %d MB read in %v used %.1f%% of a core (budget %.0f%%)",
		st.FilesScanned, st.BytesRead>>20, scanFor, share*100, scanBudget*100)
	if st.FilesScanned == 0 {
		t.Fatal("the scan read nothing; the gate measured an idle process")
	}
	if share > scanBudget {
		t.Errorf("CPU while scanning %.1f%% of a core, PRD budget %.0f%%", share*100, scanBudget*100)
	}
}

// rssWatch samples resident memory every 50 ms and keeps the peak.
type rssWatch struct {
	once sync.Once
	done chan struct{}
	wg   sync.WaitGroup
	peak atomic.Int64
}

func watchRSS(t *testing.T) *rssWatch {
	t.Helper()
	w := &rssWatch{done: make(chan struct{})}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			if s, err := procstat.Self(); err == nil && s.RSS > w.peak.Load() {
				w.peak.Store(s.RSS)
			}
			select {
			case <-w.done:
				return
			case <-tick.C:
			}
		}
	}()
	return w
}

func (w *rssWatch) stop() int64 {
	w.once.Do(func() { close(w.done) })
	w.wg.Wait()
	return w.peak.Load()
}

type countingPublisher struct{ n atomic.Int64 }

func (p *countingPublisher) PublishFindings(_ context.Context, b protocol.FindingBatch) error {
	p.n.Add(int64(len(b.Findings)))
	return nil
}

type staticBundle struct{ b *policy.Bundle }

func (s staticBundle) Bundle() *policy.Bundle { return s.b }

func blockAadhaar() *policy.Bundle {
	return &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-1", Version: 1, Name: "block-aadhaar", Enabled: true, Order: 100,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.USB, policy.Clipboard, policy.BrowserUpload}},
				{Data: &policy.DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
			}},
			Action: policy.Action{Verdict: policy.Block, CreateIncident: true},
		}},
		DefaultVerdict: policy.Log,
		FailOpen:       true,
	}
}

func synthAadhaar(t *testing.T) string {
	t.Helper()
	const payload = "23456789012"
	cd, ok := detection.VerhoeffCheckDigit(payload)
	if !ok {
		t.Fatal("could not generate a test Aadhaar number")
	}
	return payload + string(cd)
}

func testCipher(t *testing.T) spool.Cipher {
	t.Helper()
	c, err := spool.NewAESCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return c
}
