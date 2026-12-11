package api

import (
	"sync"
	"time"
)

// logLimiterEvery is how often a rate-limited warning may be logged.
const logLimiterEvery = time.Minute

// logLimiter lets one log line through per logLimiterEvery and counts the
// ones it held back, so a failure on a hot path is visible without
// flooding the log. The zero value is ready to use.
type logLimiter struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

// allow reports whether to log now and, if so, how many were held back
// since the last line that was logged.
func (l *logLimiter) allow(now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.last.IsZero() && now.Sub(l.last) < logLimiterEvery {
		l.suppressed++
		return false, 0
	}
	n := l.suppressed
	l.last, l.suppressed = now, 0
	return true, n
}
