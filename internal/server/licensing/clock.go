package licensing

import (
	"sync/atomic"
	"time"
)

// atomicTime is the high-water mark shared between the stamping loop and every
// request that asks what time it effectively is. A plain time.Time would be a
// data race read by the seat check on one goroutine and written by Run on
// another, and this one is small enough not to be worth a mutex.
type atomicTime struct{ v atomic.Pointer[time.Time] }

func (a *atomicTime) set(t time.Time) { a.v.Store(&t) }

func (a *atomicTime) get() time.Time {
	if p := a.v.Load(); p != nil {
		return *p
	}
	return time.Time{}
}
