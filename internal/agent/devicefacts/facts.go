// Package devicefacts reads the machine facts the console's Device 360 page
// shows: the person signed in at the console, the primary local address,
// whether the system disk is encrypted, and how full it is.
//
// Each fact is read with what the operating system offers without extra
// software, and each one that cannot be read is left empty rather than
// guessed: the console says "not reported" for an empty fact, and a wrong
// "encrypted" is worse than none. The slow probes (disk encryption starts
// PowerShell on Windows) are cached; the cheap ones are read on every
// heartbeat.
package devicefacts

import (
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Cache lifetimes. Encryption changes rarely and its probe is the slow one;
// the signed-in user changes at sign-in and sign-out.
const (
	encryptionTTL = 6 * time.Hour
	userTTL       = 5 * time.Minute
	// encryptionRetry is how soon a probe that could not tell (a timeout,
	// a tool missing for a moment) is asked again, rather than leaving
	// "unknown" for the whole encryptionTTL.
	encryptionRetry = 15 * time.Minute
)

// Probes are the per-OS readers; a test replaces them.
type Probes struct {
	User       func() string
	IP         func() string
	Encryption func() (state, method string)
	Disk       func() (free, total int64, ok bool)
}

// Collector caches the slow facts between heartbeats. The zero value is not
// usable; call New.
type Collector struct {
	probes Probes
	now    func() time.Time

	mu        sync.Mutex
	user      string
	userAt    time.Time
	encState  string
	encMethod string
	encAt     time.Time
}

// New returns a collector for this machine.
func New() *Collector { return NewWith(nativeProbes(), time.Now) }

// NewWith returns a collector over the given probes; nil probes read nothing.
func NewWith(p Probes, now func() time.Time) *Collector {
	if now == nil {
		now = time.Now
	}
	return &Collector{probes: p, now: now}
}

// Collect reads the facts, from cache where the probe is slow.
func (c *Collector) Collect() protocol.DeviceFacts {
	now := c.now()
	out := protocol.DeviceFacts{CollectedAt: now.UTC()}

	c.mu.Lock()
	if c.probes.User != nil && (c.userAt.IsZero() || now.Sub(c.userAt) >= userTTL) {
		c.user, c.userAt = c.probes.User(), now
	}
	encTTL := encryptionTTL
	if c.encState == "" {
		encTTL = encryptionRetry
	}
	if c.probes.Encryption != nil && (c.encAt.IsZero() || now.Sub(c.encAt) >= encTTL) {
		c.encState, c.encMethod = c.probes.Encryption()
		c.encAt = now
	}
	out.PrimaryUser = c.user
	out.DiskEncryption = c.encState
	if c.encState == protocol.DiskEncryptionOn {
		out.DiskEncryptionMethod = c.encMethod
	}
	c.mu.Unlock()

	if c.probes.IP != nil {
		out.IPAddress = c.probes.IP()
	}
	if c.probes.Disk != nil {
		if free, total, ok := c.probes.Disk(); ok && total > 0 && free >= 0 && free <= total {
			out.DiskFreeBytes, out.DiskTotalBytes = free, total
		}
	}
	return out
}
