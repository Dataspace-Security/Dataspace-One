package decision_test

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// Rule 21 performance gate: the decision path must stay fast and small on
// realistic files, so a change that makes inspection quadratic or retains
// content fails CI rather than a customer's laptop. The agent itself runs
// with a 170 MB soft memory limit and two cores (cmd/dssone-agent/budget.go),
// and so does this test.
//
// This is the worst case the inline channels see: a 256 KB file that is
// nothing but identifiers, alternating with a 1 MB document. The PRD's 100 ms
// inline target is gated on typical inline content in
// TestAgentInlineDecisionBudget; this file is not under it yet, and that
// test's comment says exactly why. budgetP95 was 400 ms until the hot-path
// work that came with that gate (p95 175 ms -> about 100 ms on the
// development machine); it was then 200 ms, twice the measured figure, but
// shared CI runners measured 205-335 ms on unchanged code (2026-12-11) while
// the development machine measured 95 ms. It is 300 ms: three times the
// development figure, which a quadratic or content-retaining change still
// crosses on any runner.
const (
	budgetDecisions = 120
	budgetP95       = 300 * time.Millisecond
	// budgetMBps is the least inspection throughput on the decision path.
	// Measured at about 10 MB/s on two cores (2026-12-09, after the
	// required-literal prefilter, two-core search, windowed matching in its
	// three modes, chunked dense-text search and the linear overlap pass); a
	// regression of about 40% fails.
	budgetMBps        = 5.5
	budgetHeapGrowth  = 48 << 20
	budgetMatchedFile = 256 << 10
	budgetPlainFile   = 1 << 20
)

func TestAgentDecisionBudget(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("budget gate skipped in -short and under the race detector (its own CI step runs it)")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	dir := t.TempDir()
	var matched strings.Builder
	matched.WriteString("name,aadhaar\n")
	row := "A Sharma," + synthAadhaar(t) + "\n"
	for matched.Len() < budgetMatchedFile {
		matched.WriteString(row)
	}
	plain := strings.Repeat("The quarterly plan covers hiring, travel and the office move. ", budgetPlainFile/64)
	files := map[string]string{"customers.csv": matched.String(), "notes.txt": plain}
	var paths []string
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}

	loop := newLoop(blockRestrictedToUSB())
	// Warm up caches the way a running agent has them.
	for _, p := range paths {
		fi, _ := os.Stat(p)
		if _, err := loop.Evaluate(usbCopy(p, fi.Size())); err != nil {
			t.Fatal(err)
		}
	}
	type result struct {
		p95, mean time.Duration
		mbps      float64
		growth    int64
	}
	measure := func() result {
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)

		lat := make([]time.Duration, 0, budgetDecisions)
		var bytes int64
		start := time.Now()
		for i := 0; i < budgetDecisions; i++ {
			p := paths[i%len(paths)]
			fi, _ := os.Stat(p)
			bytes += fi.Size()
			t0 := time.Now()
			if _, err := loop.Evaluate(usbCopy(p, fi.Size())); err != nil {
				t.Fatal(err)
			}
			lat = append(lat, time.Since(t0))
		}
		total := time.Since(start)
		runtime.GC()
		var after runtime.MemStats
		runtime.ReadMemStats(&after)

		sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
		return result{
			p95:    lat[len(lat)*95/100],
			mean:   total / budgetDecisions,
			mbps:   float64(bytes) / (1 << 20) / total.Seconds(),
			growth: int64(after.HeapInuse) - int64(before.HeapInuse),
		}
	}
	r := measure()
	t.Logf("decisions %d: p95 %v, mean %v, %.1f MB/s, heap growth %d KB", budgetDecisions, r.p95, r.mean, r.mbps, r.growth>>10)
	if r.p95 > budgetP95 || r.mbps < budgetMBps {
		// A busy CI runner (a slow neighbour, parallel packages) can miss
		// the timing budget once; a real regression misses it twice. The
		// heap gate is not timing and is not re-measured.
		growth := r.growth
		r = measure()
		r.growth = growth
		t.Logf("re-measured: p95 %v, mean %v, %.1f MB/s", r.p95, r.mean, r.mbps)
	}
	p95, mbps, growth := r.p95, r.mbps, r.growth
	if p95 > budgetP95 {
		t.Errorf("p95 decision latency %v, budget %v", p95, budgetP95)
	}
	if mbps < budgetMBps {
		t.Errorf("inspection throughput %.2f MB/s, budget at least %.1f MB/s", mbps, budgetMBps)
	}
	if growth > budgetHeapGrowth {
		t.Errorf("heap grew %d MB over %d decisions, budget %d MB: content is being retained",
			growth>>20, budgetDecisions, budgetHeapGrowth>>20)
	}
}
