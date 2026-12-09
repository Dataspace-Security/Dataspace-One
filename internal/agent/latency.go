package agent

import (
	"slices"
	"sync"
	"time"
)

// decisionWindow keeps how long the last synchronous decisions took -- the
// ones a person or a process waits on (the kernel shim, the browser) -- so
// the heartbeat can report the 95th percentile. The PRD's target is a p95
// under 100 ms; without the figure nobody could tell whether a fleet meets
// it, or which machines do not.
//
// A fixed ring of the last decisionWindowSize: no allocation per decision,
// and a figure that follows the machine as it is now rather than since boot.
const decisionWindowSize = 1024

type decisionWindow struct {
	mu   sync.Mutex
	buf  [decisionWindowSize]time.Duration
	n    int
	next int
}

func (w *decisionWindow) add(d time.Duration) {
	w.mu.Lock()
	w.buf[w.next] = d
	w.next = (w.next + 1) % decisionWindowSize
	if w.n < decisionWindowSize {
		w.n++
	}
	w.mu.Unlock()
}

// p95 is the 95th-percentile duration in milliseconds (rounded up, so a
// sub-millisecond p95 reads 1, not "none") and how many samples it is over.
func (w *decisionWindow) p95() (ms int64, samples int) {
	w.mu.Lock()
	n := w.n
	sorted := make([]time.Duration, n)
	copy(sorted, w.buf[:n])
	w.mu.Unlock()
	if n == 0 {
		return 0, 0
	}
	slices.Sort(sorted)
	idx := (n*95+99)/100 - 1
	d := sorted[max(0, min(idx, n-1))]
	return int64((d + time.Millisecond - 1) / time.Millisecond), n
}
