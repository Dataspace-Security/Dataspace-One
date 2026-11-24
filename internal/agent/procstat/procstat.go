// Package procstat measures the agent's own CPU and memory for its heartbeat.
//
// The heartbeat has carried cpu_percent and rss_bytes since the protocol was
// written (docs/AGENT_PROTOCOL.md section 2), and the console's rollout health
// gate averages the first and maxes the second. Until this package, the agent
// never filled cpu_percent at all -- every device reported 0 -- and rss_bytes
// was the Go runtime's memory obtained from the OS (runtime.MemStats.Sys),
// which is not what is resident. A pilot measuring the agent's footprint from
// its heartbeats would have measured nothing.
//
// CPU is reported as a percentage of one core over the interval since the
// previous reading, the unit top and Task Manager's per-process column use on
// a single core. Resident memory is the working set (Windows) or resident set
// (Linux). Where the platform gives no cheap, cgo-free current figure (macOS),
// RSS is reported as unknown (0) and the caller keeps its fallback.
package procstat

import (
	"sync"
	"time"
)

// Sample is one reading of this process.
type Sample struct {
	// CPU is user plus system time consumed since the process started.
	CPU time.Duration
	// RSS is resident memory in bytes; 0 when the platform cannot say.
	RSS int64
}

// Self reads the current process. It is implemented per platform.
func Self() (Sample, error) { return self() }

// Meter turns successive samples into a CPU percentage.
type Meter struct {
	mu     sync.Mutex
	read   func() (Sample, error)
	now    func() time.Time
	last   Sample
	lastAt time.Time
	ok     bool
}

// NewMeter starts measuring from now.
func NewMeter() *Meter { return newMeter(Self, time.Now) }

func newMeter(read func() (Sample, error), now func() time.Time) *Meter {
	m := &Meter{read: read, now: now}
	if s, err := read(); err == nil {
		m.last, m.lastAt, m.ok = s, now(), true
	}
	return m
}

// Read returns CPU percent of one core since the previous Read (or since the
// meter was made) and current resident memory. ok is false when the platform
// could not be read; the caller then reports what it reported before.
func (m *Meter) Read() (cpuPercent float64, rss int64, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, err := m.read()
	if err != nil {
		return 0, 0, false
	}
	at := m.now()
	if m.ok {
		if wall := at.Sub(m.lastAt); wall > 0 && s.CPU >= m.last.CPU {
			cpuPercent = float64(s.CPU-m.last.CPU) / float64(wall) * 100
		}
	}
	m.last, m.lastAt, m.ok = s, at, true
	return cpuPercent, s.RSS, true
}
