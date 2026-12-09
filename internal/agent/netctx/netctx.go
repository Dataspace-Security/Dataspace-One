// Package netctx reads the facts the agent needs to decide whether the device
// is on the corporate network (policy.CorporateNetwork.Decide): its own
// addresses, the names of its interfaces that are up, and its DNS search
// suffixes.
//
// Nothing here goes on the network: no probe of a corporate host, no lookup.
// The decision has to work offline and must not leak to a hostile network
// that the device is looking for its employer. The facts are read at most
// once per Interval and shared by every decision in between, because they
// change when the user moves, not per file.
package netctx

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
)

// Interval is how long one reading is reused.
const Interval = 30 * time.Second

// Reader caches the device's network facts.
type Reader struct {
	mu   sync.Mutex
	at   time.Time
	last policy.NetworkFacts
	now  func() time.Time
	read func() policy.NetworkFacts
}

// New returns a Reader over the running system.
func New() *Reader { return &Reader{now: time.Now, read: Read} }

// Facts returns the current facts, read again when the last reading is older
// than Interval.
func (r *Reader) Facts() policy.NetworkFacts {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.now(); r.at.IsZero() || now.Sub(r.at) >= Interval {
		r.last, r.at = r.read(), now
	}
	return r.last
}

// Read reads the facts now.
func Read() policy.NetworkFacts {
	var f policy.NetworkFacts
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			f.Interfaces = append(f.Interfaces, ifc.Name)
			addrs, err := ifc.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok {
					if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
						f.Addrs = append(f.Addrs, ip.Unmap())
					}
				}
			}
		}
	}
	f.DNSSuffixes = dnsSuffixes()
	return f
}
