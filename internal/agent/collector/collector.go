// Package collector defines what the agent observes and how platform-specific
// watchers report it.
//
// Collectors are deliberately dumb. They notice that something happened and say
// so; they do no inspection, no classification, and no policy evaluation. That
// keeps the per-platform code -- the part that cannot be tested off its own
// operating system -- as small and as boring as possible, and it puts every
// interesting decision in one place that runs everywhere.
package collector

import (
	"context"
	"time"
)

// Channel names must match the server's allowlist in internal/server/ingest.
const (
	ChannelFile          = "file"
	ChannelUSB           = "usb"
	ChannelClipboard     = "clipboard"
	ChannelPrint         = "print"
	ChannelNetworkShare  = "network_share"
	ChannelCloudSync     = "cloud_sync"
	ChannelBrowserUpload = "browser_upload"
	ChannelArchive       = "archive"
)

// Operations an observation can describe.
const (
	OpCreate  = "create"
	OpModify  = "modify"
	OpCopy    = "file_copy"
	OpRename  = "rename"
	OpDelete  = "delete"
	OpRead    = "read"
	OpCopyOut = "clipboard_copy"
	OpPrint   = "print_job"
	OpMount   = "volume_mount"
)

type Actor struct {
	User    string
	Process string
	SID     string
}

type Object struct {
	// Path is empty for observations with no file behind them, such as a
	// clipboard copy.
	Path string
	Size int64
}

type Destination struct {
	// Kind is the vocabulary the risk model scores on: removable, external,
	// personal, printer, share, internal.
	Kind   string
	Volume string
	Serial string
	Domain string
	Path   string
}

// Observation is one thing a collector noticed.
type Observation struct {
	Channel     string
	Operation   string
	OccurredAt  time.Time
	Actor       Actor
	Object      Object
	Destination Destination

	// Inline carries content that exists only in memory -- clipboard text, a
	// print job's spooled body. When it is set, the decision loop inspects it
	// directly instead of opening Object.Path.
	Inline []byte
}

// Collector watches one channel.
//
// Run blocks until ctx is cancelled and must not panic: a collector runs in the
// same process as the decision loop, and taking that down would stop protection
// on the endpoint entirely. Implementations recover internally and report
// through the health counters rather than propagating a panic.
type Collector interface {
	// Name identifies the collector in health reporting and logs.
	Name() string
	// Run emits observations until ctx ends. Sending must respect ctx so a
	// slow consumer cannot wedge shutdown.
	Run(ctx context.Context, out chan<- Observation) error
}

// Emit sends an observation without blocking shutdown.
//
// Every collector uses this rather than a bare channel send. A collector
// blocked forever on a full channel is a collector that never notices ctx is
// done, and the agent then hangs on stop -- which on Windows means the service
// control manager kills it, which looks like a crash in the health counters.
func Emit(ctx context.Context, out chan<- Observation, obs Observation) bool {
	if obs.OccurredAt.IsZero() {
		obs.OccurredAt = time.Now().UTC()
	}
	select {
	case out <- obs:
		return true
	case <-ctx.Done():
		return false
	}
}
