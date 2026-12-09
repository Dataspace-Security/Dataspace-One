package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Nearest-source selection (PRD 35).
//
// A grant can offer several places to fetch the same bytes: the site's relays
// and peers, the site mirror, and the central address (the vendor's own URL
// for a vendor-addressed package, which is every package with one: the
// server stays vendor-first and never proxies those bytes). Which of them is
// nearest depends on the site: a branch office on a thin link wants its
// relay, a home worker on fibre the vendor's CDN.
//
// Before a fresh download, when this device has no recent measurement for
// its site, it times a small read (probeBytes) from each source: time to the
// first byte and throughput. The fastest is remembered per site, on disk, for
// sourceFresh, and tried first; the others follow in the usual order. The
// device reports what it measured on its patch sync, and the server passes
// the site's latest answer in each grant as a hint for a device that has
// not measured yet. Whatever the source, the bytes are checked against the
// signed ticket, so a fast wrong source is just a wasted attempt.

const (
	probeBytes   = 64 << 10
	probeTimeout = 10 * time.Second
	sourceFresh  = 24 * time.Hour
	sourcesFile  = "sources.json"
)

// sourceCand is one place the grant offers.
type sourceCand struct {
	key  string // "relay:<device id>", "mirror", "vendor" or "central"
	open func(ctx context.Context, from int64) (*http.Response, string, error)
}

// SourceMeasure is one probe's result.
type SourceMeasure struct {
	Key       string    `json:"key"`
	LatencyMS int       `json:"latency_ms"`
	Kbps      int       `json:"kbps"`
	At        time.Time `json:"at"`
}

// SourceMemory remembers the nearest source per site.
type SourceMemory struct {
	Path string
	Now  func() time.Time

	mu     sync.Mutex
	loaded bool
	sites  map[string]SourceMeasure
	latest *protocol.PatchSourceMeasure
}

// NewSourceMemory keeps its state under dir.
func NewSourceMemory(dir string) *SourceMemory {
	return &SourceMemory{Path: filepath.Join(dir, sourcesFile)}
}

func (s *SourceMemory) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *SourceMemory) load() {
	if s.loaded {
		return
	}
	s.loaded = true
	s.sites = map[string]SourceMeasure{}
	if s.Path == "" {
		return
	}
	if raw, err := os.ReadFile(s.Path); err == nil {
		_ = json.Unmarshal(raw, &s.sites)
	}
}

// Choice is the remembered source for a site, when still fresh.
func (s *SourceMemory) Choice(site string) (SourceMeasure, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	m, ok := s.sites[site]
	if !ok || s.now().Sub(m.At) > sourceFresh {
		return SourceMeasure{}, false
	}
	return m, true
}

// Remember stores a site's nearest source.
func (s *SourceMemory) Remember(site string, m SourceMeasure) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	m.At = s.now()
	s.sites[site] = m
	kind, ref, _ := strings.Cut(m.Key, ":")
	s.latest = &protocol.PatchSourceMeasure{Source: kind, Ref: ref, LatencyMS: m.LatencyMS, Kbps: m.Kbps}
	if s.Path == "" {
		return
	}
	if raw, err := json.Marshal(s.sites); err == nil {
		_ = writeFileAtomic(s.Path, raw, 0o600)
	}
}

// Latest is the newest measurement, for the sync.
func (s *SourceMemory) Latest() *protocol.PatchSourceMeasure {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.latest
}

// ProbeFunc measures one source.
type ProbeFunc func(ctx context.Context, c sourceCand) (SourceMeasure, error)

// defaultProbe reads up to probeBytes from the source and times it.
func defaultProbe(ctx context.Context, c sourceCand) (SourceMeasure, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	start := time.Now()
	resp, _, err := c.open(ctx, 0)
	if err != nil {
		return SourceMeasure{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return SourceMeasure{}, io.ErrUnexpectedEOF
	}
	first := time.Since(start)
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, probeBytes))
	total := time.Since(start)
	if n == 0 {
		return SourceMeasure{}, io.ErrUnexpectedEOF
	}
	ms := max(total.Milliseconds(), 1)
	return SourceMeasure{Key: c.key, LatencyMS: int(first.Milliseconds()), Kbps: int(n * 8 / ms)}, nil
}

// orderSources puts the nearest source first. With no memory and no
// probing the grant's own order stands (relays, mirror, central).
func (d *Downloader) orderSources(ctx context.Context, site, hint string, cands []sourceCand, fresh bool) []sourceCand {
	if d.Sources == nil || len(cands) < 2 {
		return cands
	}
	pick := ""
	if m, ok := d.Sources.Choice(site); ok {
		pick = m.Key
	} else if fresh {
		probe := d.Probe
		if probe == nil {
			probe = defaultProbe
		}
		var got []SourceMeasure
		for _, c := range cands {
			if m, err := probe(ctx, c); err == nil {
				m.Key = c.key
				got = append(got, m)
			}
		}
		if len(got) > 0 {
			sort.SliceStable(got, func(i, j int) bool {
				if got[i].Kbps != got[j].Kbps {
					return got[i].Kbps > got[j].Kbps
				}
				return got[i].LatencyMS < got[j].LatencyMS
			})
			d.Sources.Remember(site, got[0])
			pick = got[0].Key
			d.log().Info("nearest patch source measured", "site", site, "source", pick, "kbps", got[0].Kbps,
				"latency_ms", got[0].LatencyMS)
		}
	}
	if pick == "" {
		pick = hint // the site's answer from another device
	}
	for i, c := range cands {
		if c.key == pick && i > 0 {
			out := append([]sourceCand{c}, cands[:i]...)
			return append(out, cands[i+1:]...)
		}
	}
	return cands
}
