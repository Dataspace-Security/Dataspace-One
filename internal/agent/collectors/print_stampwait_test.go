package collectors

import (
	"testing"
	"time"
)

func TestStampWait(t *testing.T) {
	w := newStampWait[string](10 * time.Second)
	t0 := time.Now()
	if w.observe(1, "a", false, t0) {
		t.Fatal("unstamped job reported on first sight")
	}
	if !w.observe(1, "a", true, t0.Add(2*time.Second)) {
		t.Fatal("stamped job not reported")
	}
	if w.observe(2, "b", false, t0) || !w.observe(2, "b", false, t0.Add(11*time.Second)) {
		t.Fatal("job not reported after grace")
	}
	w.observe(3, "c", false, t0)
	if g := w.gone(map[uint32]bool{}); len(g) != 1 || g[0] != "c" {
		t.Fatalf("gone = %v", g)
	}
	if len(w.pending) != 0 {
		t.Fatal("pending not cleared")
	}
}
