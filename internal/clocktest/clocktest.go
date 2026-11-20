// Package clocktest is a clock a test can move, for the tests that need a
// server to believe it is some other time than the one its certificates were
// really issued at.
package clocktest

import (
	"sync"
	"time"
)

// Offset is the real time plus an offset the test can change. Safe for the
// concurrent use a server under test makes of it.
type Offset struct {
	mu     sync.Mutex
	offset time.Duration
}

// Now is the clock's reading; pass it as the func() time.Time a service takes.
func (c *Offset) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

// Set moves the clock to the present plus offset (negative for the past).
func (c *Offset) Set(offset time.Duration) {
	c.mu.Lock()
	c.offset = offset
	c.mu.Unlock()
}
