package decision_test

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// PRD Part L: an inline DLP decision -- the ones a person waits on, a USB
// copy, a paste, a browser upload -- answers within 100 ms at the 95th
// percentile. This gate runs each inline channel on the content it typically
// carries and fails above that.
//
// What "typically carries" means here, and why the payloads are these:
//
//   - clipboard: a pasted paragraph (4 KB) and a pasted block of a
//     spreadsheet (32 KB, 400 rows), each with identifiers in it.
//   - browser_upload: a 200 KB report that mentions an identifier every
//     couple of kilobytes, the shape of an exported statement or a case file.
//   - usb: a 1 MB ordinary document and a 64 KB customer extract (about
//     1,200 rows of six columns, one of them an Aadhaar number).
//
// Not met today, and gated separately: a large file that is nothing but
// identifiers. TestAgentDecisionBudget's 256 KB CSV -- every line a match
// for several detectors -- takes about 100 ms at p95 on two cores, and its
// gate is 200 ms. What holds it there is the detector set, not the decision
// loop: each of the 35 built-in detectors runs its own regular expression
// over the text, and on digit-dense content none of their prefilters can
// skip anything, so the work is 35 passes at roughly 40-50 MB/s each (Go's
// backtracking matcher), about 130 ms of CPU spread over the two cores. The
// two hot-path fixes made with this gate (resolveOverlaps no longer
// quadratic, findChunked instead of a whole-text search) took it from 175 ms
// to about 100 ms. Getting a 256 KB extract reliably under 100 ms needs one
// shared pass for the numeric detectors (one tokenisation of digit runs
// that every numeric detector reads), or deciding on the first window and
// finishing the count after the verdict; both change the detection engine's
// shape and are left as the next step (docs/PRD_GAP_AUDIT.md).
//
// Reference: on the 16-core development machine, at the agent's two cores,
// p95 is about 20 ms (clipboard), 6 ms (upload) and 33 ms (usb) as of
// 2026-12-09. The 100 ms gate leaves room for a CI runner about twice slower;
// a regression that makes inspection quadratic, or rescans content per
// policy, blows through it.
const inlineP95 = 100 * time.Millisecond

// inlineRounds is how many decisions each channel's percentile is taken over.
const inlineRounds = 60

func blockRestrictedInline() *policy.Bundle {
	return &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-inline", Version: 1, Name: "block-inline", Enabled: true, Order: 100,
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

func TestAgentInlineDecisionBudget(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("budget gate skipped in -short and under the race detector (its own CI step runs it)")
	}
	// The agent runs on two cores (cmd/dssone-agent/budget.go); measure on
	// the same, not on however many the CI runner has.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))

	aadhaar := synthAadhaar(t)
	dir := t.TempDir()

	paragraph := strings.Repeat("Please process the refund for the account holder named below before Friday. ", 50)
	paragraph = paragraph[:2000] + " Aadhaar " + aadhaar + " " + paragraph[2000:]

	var sheet strings.Builder
	for i := 0; sheet.Len() < 32<<10; i++ {
		fmt.Fprintf(&sheet, "%d\tA Sharma\tPune\t%s\t%d.00\n", 1000+i, aadhaar, 100+i)
	}

	var report strings.Builder
	prose := "The customer called about the disputed transfer and was told the branch would review it within the week. "
	for i := 0; report.Len() < 200<<10; i++ {
		report.WriteString(strings.Repeat(prose, 18))
		fmt.Fprintf(&report, "Reference customer Aadhaar %s, case %d.\n", aadhaar, i)
	}

	var extract strings.Builder
	extract.WriteString("customer_id,name,city,mobile_masked,aadhaar,balance\n")
	for i := 0; extract.Len() < 64<<10; i++ {
		fmt.Fprintf(&extract, "C%06d,A Sharma,Pune,XXXXXX%04d,%s,%d.%02d\n", i, i%10000, aadhaar, 1000+i, i%100)
	}
	plain := strings.Repeat("The quarterly plan covers hiring, travel and the office move. ", budgetPlainFile/64)

	write := func(name, body string) (string, int64) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p, int64(len(body))
	}
	extractPath, extractSize := write("customers.csv", extract.String())
	plainPath, plainSize := write("plan.txt", plain)

	paste := func(text string) collector.Observation {
		return collector.Observation{
			Channel: collector.ChannelClipboard, Operation: collector.OpCopyOut, OccurredAt: time.Now().UTC(),
			Destination: collector.Destination{Kind: "external"}, Inline: []byte(text),
		}
	}
	upload := func(text string) collector.Observation {
		return collector.Observation{
			Channel: collector.ChannelBrowserUpload, Operation: collector.OpUpload, OccurredAt: time.Now().UTC(),
			Object:      collector.Object{Path: "statement.txt", Size: int64(len(text))},
			Destination: collector.Destination{Kind: "external", Domain: "example.com"}, Inline: []byte(text),
		}
	}

	channels := []struct {
		name string
		obs  []collector.Observation
	}{
		{"clipboard", []collector.Observation{paste(paragraph), paste(sheet.String())}},
		{"browser_upload", []collector.Observation{upload(report.String())}},
		{"usb", []collector.Observation{usbCopy(extractPath, extractSize), usbCopy(plainPath, plainSize)}},
	}

	loop := newLoop(blockRestrictedInline())
	for _, ch := range channels {
		// Warm up as a running agent is.
		for _, o := range ch.obs {
			res, err := loop.Evaluate(o)
			if err != nil {
				t.Fatal(err)
			}
			if ch.name != "usb" || o.Object.Path == extractPath {
				if res.Verdict != policy.Block {
					t.Fatalf("%s: verdict %q, want block -- the gate must time a real decision", ch.name, res.Verdict)
				}
			}
		}
		measure := func() (p50, p95 time.Duration) {
			lat := make([]time.Duration, 0, inlineRounds)
			for i := 0; i < inlineRounds; i++ {
				o := ch.obs[i%len(ch.obs)]
				t0 := time.Now()
				if _, err := loop.Evaluate(o); err != nil {
					t.Fatal(err)
				}
				lat = append(lat, time.Since(t0))
			}
			sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
			return lat[len(lat)/2], lat[len(lat)*95/100]
		}
		p50, p95 := measure()
		t.Logf("%s: p50 %v, p95 %v over %d decisions", ch.name, p50, p95, inlineRounds)
		if p95 > inlineP95 {
			// A busy machine (parallel test packages, a CI neighbour) can
			// push one sample over; a real regression is over twice. Measure
			// once more before failing.
			p50, p95 = measure()
			t.Logf("%s: re-measured p50 %v, p95 %v", ch.name, p50, p95)
		}
		if p95 > inlineP95 {
			t.Errorf("%s: inline decision p95 %v, PRD budget %v", ch.name, p95, inlineP95)
		}
	}
}
