package detection

import (
	"crypto/sha256"
	"strings"
	"testing"
	"time"
)

// DLP-7: a key placed after the first window, and one split across the
// window boundary, are both found; matches inside the repeated prefix are
// not counted twice.
func TestScanRestFindsDataPastTheFirstWindow(t *testing.T) {
	reg := Default()
	opt := DefaultOptions()
	const window = 64 << 10
	key := "ABCPE1234F"
	pad := strings.Repeat("x", window)

	first := reg.Scan(pad, opt)
	if first.Count("pan") != 0 {
		t.Skip("filler matched; adjust the test")
	}
	if one := reg.Scan("PAN card number "+key+" end", opt); one.Count("pan") == 0 {
		t.Skip("pan detector not in the default registry")
	}
	// Split across the boundary: half in the prefix, half in the new bytes.
	prefix := pad[:len(pad)-30] + " PAN card number " + key[:5]
	rest := key[5:] + " end " + strings.Repeat("x", window) + " PAN card number " + key + " end"
	res, complete := reg.ScanRest(first, strings.NewReader(rest), []byte(prefix), opt,
		StreamOptions{Window: window}, sha256.New())
	if !complete {
		t.Fatal("not complete")
	}
	if got := res.Count("pan"); got != 2 {
		t.Fatalf("pan count = %d, want 2 (split + tail)", got)
	}
	if res.Label.Rank < Restricted.Rank {
		t.Fatalf("label = %v, want RESTRICTED from data past the first window", res.Label)
	}
}

func TestScanRestStopsAtItsBounds(t *testing.T) {
	reg := Default()
	big := strings.Repeat("a", 1<<20)
	_, complete := reg.ScanRest(Result{}, strings.NewReader(big), nil, DefaultOptions(),
		StreamOptions{Window: 64 << 10, MaxBytes: 128 << 10}, nil)
	if complete {
		t.Fatal("byte bound ignored")
	}
	_, complete = reg.ScanRest(Result{}, strings.NewReader(big), nil, DefaultOptions(),
		StreamOptions{Window: 64 << 10, Deadline: time.Now().Add(-time.Second)}, nil)
	if complete {
		t.Fatal("deadline ignored")
	}
}
