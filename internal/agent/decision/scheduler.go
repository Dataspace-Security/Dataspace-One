package decision

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"

	"github.com/dataspace-security/dataspace-dlp/internal/extract"
)

// ExecutionLane separates real-time user operations from background DAR scans
// so background OCR never starves inline enforcement.
type ExecutionLane string

const (
	LaneFastPath ExecutionLane = "fast-path" // clipboard, screenshots
	LaneDIUDIM   ExecutionLane = "diu-dim"   // file open/save/print, browser upload, USB, AI prompts
	LaneDAR      ExecutionLane = "dar"       // background data-at-rest discovery
)

// SchedulerConfig sets per-lane concurrency reservations.
type SchedulerConfig struct {
	FastPathSlots int
	DIUDIMSlots   int
	DARSlots      int
}

// LaneStats exposes queue and active counts for telemetry.
type LaneStats struct {
	FastPathActive int64
	DIUDIMActive   int64
	DARActive      int64
	RealtimeQueued int64
	DARDeferred    int64
}

// PriorityScheduler enforces strict concurrency isolation across Fast Path,
// DIU/DIM, and DAR lanes. Real-time lanes have dedicated reserved slots and
// DAR yields when real-time work is queued.
type PriorityScheduler struct {
	fastSem chan struct{}
	diuSem  chan struct{}
	darSem  chan struct{}

	fastActive     atomic.Int64
	diuActive      atomic.Int64
	darActive      atomic.Int64
	realtimeQueued atomic.Int64
	darDeferred    atomic.Int64

	mu     sync.Mutex
	closed bool
}

// NewPriorityScheduler constructs a scheduler with reserved real-time capacity.
func NewPriorityScheduler(cfg SchedulerConfig) *PriorityScheduler {
	if cfg.FastPathSlots <= 0 {
		cfg.FastPathSlots = 4
	}
	if cfg.DIUDIMSlots <= 0 {
		cfg.DIUDIMSlots = 4
	}
	if cfg.DARSlots <= 0 {
		cfg.DARSlots = 2
	}
	return &PriorityScheduler{
		fastSem: make(chan struct{}, cfg.FastPathSlots),
		diuSem:  make(chan struct{}, cfg.DIUDIMSlots),
		darSem:  make(chan struct{}, cfg.DARSlots),
	}
}

// Acquire reserves a slot in the requested lane, respecting context cancellation.
// DAR acquisition fails fast with ErrDARDeferred when real-time work is queued.
func (s *PriorityScheduler) Acquire(ctx context.Context, lane ExecutionLane) (func(), error) {
	if s == nil {
		return func() {}, nil
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, errors.New("scheduler closed")
	}

	switch lane {
	case LaneFastPath:
		s.realtimeQueued.Add(1)
		defer s.realtimeQueued.Add(-1)
		select {
		case s.fastSem <- struct{}{}:
			s.fastActive.Add(1)
			return func() {
				s.fastActive.Add(-1)
				<-s.fastSem
			}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	case LaneDIUDIM:
		s.realtimeQueued.Add(1)
		defer s.realtimeQueued.Add(-1)
		select {
		case s.diuSem <- struct{}{}:
			s.diuActive.Add(1)
			return func() {
				s.diuActive.Add(-1)
				<-s.diuSem
			}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	case LaneDAR:
		if s.realtimeQueued.Load() > 0 {
			s.darDeferred.Add(1)
			return nil, ErrDARDeferred
		}
		select {
		case s.darSem <- struct{}{}:
			s.darActive.Add(1)
			return func() {
				s.darActive.Add(-1)
				<-s.darSem
			}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	default:
		return nil, errors.New("unknown execution lane")
	}
}

// ErrDARDeferred is returned when background DAR work yields to queued real-time inspection.
var ErrDARDeferred = errors.New("dar deferred for real-time priority")

// Stats returns a point-in-time snapshot of lane activity.
func (s *PriorityScheduler) Stats() LaneStats {
	return LaneStats{
		FastPathActive: s.fastActive.Load(),
		DIUDIMActive:   s.diuActive.Load(),
		DARActive:      s.darActive.Load(),
		RealtimeQueued: s.realtimeQueued.Load(),
		DARDeferred:    s.darDeferred.Load(),
	}
}

// EnforcementCapabilityMatrix returns an honest per-OS enforcement capability report
// for management console visibility.
func EnforcementCapabilityMatrix(platform string) []extract.EnforcementCapability {
	switch platform {
	case "windows":
		return []extract.EnforcementCapability{
			{Platform: "windows", Operation: "file_write", Supported: true, InterceptionMode: "minifilter", CanBlock: true, RequiresPrivilege: true},
			{Platform: "windows", Operation: "clipboard", Supported: true, InterceptionMode: "win32_clipboard_hook", CanBlock: true},
			{Platform: "windows", Operation: "browser_upload", Supported: true, InterceptionMode: "browser_extension", CanBlock: true, RequiresExtension: true},
			{Platform: "windows", Operation: "usb_write", Supported: true, InterceptionMode: "minifilter_volume", CanBlock: true, RequiresPrivilege: true},
		}
	case "darwin":
		return []extract.EnforcementCapability{
			{Platform: "darwin", Operation: "file_open", Supported: true, InterceptionMode: "endpoint_security_auth", CanBlock: true, RequiresPrivilege: true, RequiresExtension: true},
			{Platform: "darwin", Operation: "clipboard", Supported: true, InterceptionMode: "pasteboard_monitor", CanBlock: false, Limitations: []string{"observe-and-clear only"}},
			{Platform: "darwin", Operation: "browser_upload", Supported: true, InterceptionMode: "browser_extension", CanBlock: true, RequiresExtension: true},
		}
	default:
		return []extract.EnforcementCapability{
			{Platform: "linux", Operation: "file_open", Supported: true, InterceptionMode: "fanotify_perm", CanBlock: true, RequiresPrivilege: true, Limitations: []string{"no mmap/network-fs interception"}},
			{Platform: "linux", Operation: "browser_upload", Supported: true, InterceptionMode: "browser_extension", CanBlock: true, RequiresExtension: true},
		}
	}
}
