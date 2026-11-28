// Package collectors implements the per-platform watchers.
//
// Each channel has a Windows implementation using the native APIs and a
// portable one used for development on other platforms. The portable versions
// are not a pretence at parity: they exist so the agent core can be built,
// exercised, and debugged without a Windows machine, and so a missing platform
// never means a missing symbol.
package collectors

import (
	"context"
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// FileCollector watches directories for file activity.
type FileCollector struct {
	roots   []string
	channel string
	dest    collector.Destination
	actor   func() collector.Actor
}

// NewFileCollector watches the given roots. Empty roots means platform
// defaults: the user profile directories where work actually happens.
func NewFileCollector(roots []string, actor func() collector.Actor) *FileCollector {
	if actor == nil {
		actor = func() collector.Actor { return collector.Actor{} }
	}
	if len(roots) == 0 {
		roots = DefaultWatchPaths()
	}

	normalized := make([]string, 0, len(roots))
	for _, r := range roots {
		if r = normalizeRoot(r); r != "" {
			normalized = append(normalized, r)
		}
	}

	return &FileCollector{
		roots:   normalized,
		channel: collector.ChannelFile,
		dest:    collector.Destination{Kind: "internal"},
		actor:   actor,
	}
}

func (c *FileCollector) Name() string { return "file" }

// Run watches every root concurrently.
//
// One failing root does not stop the others: a watch path that does not exist
// on this particular machine is a configuration mistake, not a reason to leave
// the endpoint unmonitored.
func (c *FileCollector) Run(ctx context.Context, out chan<- collector.Observation) error {
	if len(c.roots) == 0 {
		<-ctx.Done()
		return nil
	}

	// A write inside a cloud-sync folder is the cloud-sync collector's to
	// report, as cloud_sync; reporting it here too would be the same write
	// twice, once as a file at rest. The watched folders overlap whenever
	// OneDrive has taken over Desktop and Documents.
	filtered := make(chan collector.Observation)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case obs := <-filtered:
				if InSyncRoot(obs.Object.Path) {
					continue
				}
				if !collector.Emit(ctx, out, obs) {
					return
				}
			}
		}
	}()

	done := make(chan struct{}, len(c.roots))
	for _, root := range c.roots {
		go func(root string) {
			defer func() {
				// A collector must never take the process down with it; the
				// decision loop and every other channel run in here too.
				_ = recover()
				done <- struct{}{}
			}()
			_ = watchDirectory(ctx, root, filtered, c.channel, c.dest, c.actor)
		}(root)
	}

	<-ctx.Done()
	return nil
}

// NetworkShareCollector watches mapped network drives.
//
// Separate from FileCollector because the destination kind differs, and the
// risk model scores a copy to a share differently from a write to the local
// disk.
type NetworkShareCollector struct {
	actor func() collector.Actor
}

func NewNetworkShareCollector(actor func() collector.Actor) *NetworkShareCollector {
	if actor == nil {
		actor = func() collector.Actor { return collector.Actor{} }
	}
	return &NetworkShareCollector{actor: actor}
}

func (c *NetworkShareCollector) Name() string { return "network_share" }

func (c *NetworkShareCollector) Run(ctx context.Context, out chan<- collector.Observation) error {
	roots := NetworkShareRoots()
	if len(roots) == 0 {
		<-ctx.Done()
		return nil
	}

	for _, root := range roots {
		go func(root string) {
			defer func() { _ = recover() }()
			_ = watchDirectory(ctx, root, out,
				collector.ChannelNetworkShare,
				collector.Destination{Kind: "share", Path: root},
				c.actor)
		}(root)
	}

	<-ctx.Done()
	return nil
}

// isNoise filters the churn every desktop generates constantly.
//
// Without it the agent spends its CPU budget inspecting temporary files that
// Office, browsers, and editors create and delete thousands of times an hour --
// and the false-positive rate goes up, because a half-written temp copy of a
// document looks exactly like the document.
func isNoise(path string) bool {
	lower := strings.ToLower(filepath.ToSlash(path))

	for _, fragment := range []string{
		"/appdata/local/temp/",
		"/appdata/local/microsoft/windows/inetcache/",
		"/appdata/local/microsoft/windows/explorer/",
		"/appdata/roaming/microsoft/windows/recent/",
		"/$recycle.bin/",
		"/windows/",
		"/programdata/microsoft/windows defender/",
		"/system volume information/",
		"/library/caches/",
		"/.git/",
		"/node_modules/",
	} {
		if strings.Contains(lower, fragment) {
			return true
		}
	}

	base := filepath.Base(lower)
	switch {
	case strings.HasPrefix(base, "~$"): // Office lock files
		return true
	case strings.HasPrefix(base, "."): // editor swap and dotfiles
		return true
	case strings.HasSuffix(base, ".tmp"), strings.HasSuffix(base, ".temp"):
		return true
	case strings.HasSuffix(base, ".crdownload"), strings.HasSuffix(base, ".part"):
		return true
	case strings.HasSuffix(base, ".lock"):
		return true
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
