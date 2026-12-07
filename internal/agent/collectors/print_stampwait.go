package collectors

import "time"

// printStampGrace is how long a print job is held for its stamp ACK before
// it is reported unstamped. The print-path plugin ACKs while the job is
// rendered, which is usually after the spooler first lists the job; reporting
// on first sight made print_stamped false for every job (R3).
const printStampGrace = 10 * time.Second

// stampWait decides when a seen print job is reported. It holds a job until
// its stamp ACK arrives, the grace elapses, or the job leaves the queue.
type stampWait[J any] struct {
	grace   time.Duration
	pending map[uint32]heldJob[J]
}

type heldJob[J any] struct {
	job   J
	first time.Time
}

func newStampWait[J any](grace time.Duration) *stampWait[J] {
	return &stampWait[J]{grace: grace, pending: map[uint32]heldJob[J]{}}
}

// observe is called for a job seen in this poll. It returns true when the
// job should be reported now (stamped, or held past the grace).
func (w *stampWait[J]) observe(id uint32, job J, stamped bool, now time.Time) bool {
	h, held := w.pending[id]
	if stamped || (held && now.Sub(h.first) >= w.grace) {
		delete(w.pending, id)
		return true
	}
	if !held {
		w.pending[id] = heldJob[J]{job: job, first: now}
	}
	return false
}

// gone returns the held jobs not seen in this poll (they left the queue) and
// forgets them; the caller reports each, re-checking the stamp once.
func (w *stampWait[J]) gone(seenThisPoll map[uint32]bool) []J {
	var out []J
	for id, h := range w.pending {
		if !seenThisPoll[id] {
			out = append(out, h.job)
			delete(w.pending, id)
		}
	}
	return out
}
