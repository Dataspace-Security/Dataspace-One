package detection

import (
	"errors"
	"io"
	"time"
)

// DLP-7: content past the first inspection window used to go unread, so a
// file with its data after the first 8 MB passed as clean. ScanRest reads the
// rest of a plain file in windows of the same size, each starting a little
// before the previous one ended so an identifier split across the boundary is
// still seen, and folds the matches into the first window's result.

// StreamOverlap is how much of the previous window each window repeats:
// longer than any identifier or key a detector matches.
const StreamOverlap = 4096

// maxStreamMatches bounds the matches kept from the rest of a file. Counts
// keep counting past it; only the per-match list stops growing.
const maxStreamMatches = 1000

// StreamOptions bounds ScanRest. MaxBytes is how much more is read after the
// first window; a zero Deadline means none. Charge, when set, is called with
// each window's size before it is read (a rate limiter).
type StreamOptions struct {
	Window   int
	MaxBytes int64
	Deadline time.Time
	Charge   func(n int64)
}

// ScanRest continues first, the result of scanning a file's first window, over
// rd (the file positioned just after that window). prefix is the tail of the
// first window, repeated at the start of the next one. Every byte read is
// written to sum, so a cache key can cover what was inspected. complete is
// false when a bound stopped the read before the end of the file.
func (r *Registry) ScanRest(first Result, rd io.Reader, prefix []byte, opt Options, so StreamOptions, sum io.Writer) (res Result, complete bool) {
	res = first
	if res.Counts == nil {
		res.Counts = map[string]int{}
	}
	if res.Confidence == nil {
		res.Confidence = map[string]float64{}
	}
	if so.Window <= StreamOverlap {
		return res, false
	}
	if len(prefix) > StreamOverlap {
		prefix = prefix[len(prefix)-StreamOverlap:]
	}
	buf := make([]byte, so.Window)
	p := copy(buf, prefix)
	var read int64
	opt.MaxBytes = so.Window
	for {
		if so.MaxBytes > 0 && read >= so.MaxBytes {
			return r.relabel(res), false
		}
		if !so.Deadline.IsZero() && time.Now().After(so.Deadline) {
			return r.relabel(res), false
		}
		want := len(buf) - p
		if so.MaxBytes > 0 && int64(want) > so.MaxBytes-read {
			want = int(so.MaxBytes - read)
		}
		if so.Charge != nil {
			so.Charge(int64(want))
		}
		n, err := io.ReadFull(rd, buf[p:p+want])
		if n > 0 {
			read += int64(n)
			if sum != nil {
				sum.Write(buf[p : p+n])
			}
			win := r.Scan(string(buf[:p+n]), opt)
			for _, m := range win.Matches {
				// Entirely inside the repeated prefix: already counted.
				if m.Offset+m.Length <= p {
					continue
				}
				res.Counts[m.Detector]++
				if m.Confidence > res.Confidence[m.Detector] {
					res.Confidence[m.Detector] = m.Confidence
				}
				if len(res.Matches) < maxStreamMatches {
					res.Matches = append(res.Matches, m)
				}
			}
			end := p + n
			keep := min(StreamOverlap, end)
			copy(buf, buf[end-keep:end])
			p = keep
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return r.relabel(res), true
		}
		if err != nil {
			return r.relabel(res), false
		}
	}
}

// relabel recomputes the detection label over the merged counts, never below
// what the first window already had (it may carry a floor).
func (r *Registry) relabel(res Result) Result {
	if l := r.labelFor(res); l.Rank > res.Label.Rank {
		res.Label = l
	}
	return res
}
