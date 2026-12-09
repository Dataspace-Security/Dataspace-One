// Package logring keeps the process's most recent log lines in memory, for
// the support bundle (PRD 46).
//
// An on-prem customer asked for "recent logs" sends whatever their log
// shipping kept, which is often nothing. The ring is what the server itself
// saw in its last few thousand lines, available to the owner's support
// bundle without shell access to the host. Lines are redacted again when the
// bundle is built (internal/server/supportbundle); the ring keeps them as
// logged.
package logring

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
)

// DefaultLines is how many lines the server keeps.
const DefaultLines = 2000

// Ring is a fixed-size buffer of formatted log lines.
type Ring struct {
	mu    sync.Mutex
	lines []string
	next  int
	full  bool
}

// New makes a ring of n lines.
func New(n int) *Ring {
	if n <= 0 {
		n = DefaultLines
	}
	return &Ring{lines: make([]string, n)}
}

// Add appends one line, overwriting the oldest when full.
func (r *Ring) Add(line string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.lines[r.next] = line
	r.next = (r.next + 1) % len(r.lines)
	if r.next == 0 {
		r.full = true
	}
	r.mu.Unlock()
}

// Lines returns the kept lines, oldest first.
func (r *Ring) Lines() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.full {
		return append([]string(nil), r.lines[:r.next]...)
	}
	out := make([]string, 0, len(r.lines))
	out = append(out, r.lines[r.next:]...)
	return append(out, r.lines[:r.next]...)
}

// Handler is a slog.Handler that writes every record to the next handler
// and a JSON-formatted copy to the ring.
type Handler struct {
	next slog.Handler
	ring *Ring
	// fmt formats records as JSON into buf; guarded by mu because a
	// slog.JSONHandler writes to one writer.
	mu  *sync.Mutex
	buf *bytes.Buffer
	fmt slog.Handler
}

// NewHandler tees next into ring.
func NewHandler(next slog.Handler, ring *Ring) *Handler {
	buf := &bytes.Buffer{}
	return &Handler{next: next, ring: ring, mu: &sync.Mutex{}, buf: buf,
		fmt: slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})}
}

// Enabled: the ring keeps Info and above even when the log itself is
// quieter, and whatever the next handler shows below that.
func (h *Handler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelInfo || h.next.Enabled(ctx, l)
}

// Handle writes the record to both.
func (h *Handler) Handle(ctx context.Context, rec slog.Record) error {
	h.mu.Lock()
	h.buf.Reset()
	if err := h.fmt.Handle(ctx, rec.Clone()); err == nil {
		h.ring.Add(string(bytes.TrimRight(h.buf.Bytes(), "\n")))
	}
	h.mu.Unlock()
	if !h.next.Enabled(ctx, rec.Level) {
		return nil
	}
	return h.next.Handle(ctx, rec)
}

// WithAttrs keeps the tee on the derived handler.
func (h *Handler) WithAttrs(as []slog.Attr) slog.Handler {
	return &Handler{next: h.next.WithAttrs(as), ring: h.ring, mu: h.mu, buf: h.buf, fmt: h.fmt.WithAttrs(as)}
}

// WithGroup keeps the tee on the derived handler.
func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{next: h.next.WithGroup(name), ring: h.ring, mu: h.mu, buf: h.buf, fmt: h.fmt.WithGroup(name)}
}
