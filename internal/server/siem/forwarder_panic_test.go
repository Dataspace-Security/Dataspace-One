package siem

import (
	"context"
	"io"
	"log/slog"
	"testing"
)

// A pass that panics is recovered, counted and reported as an error, so the
// forwarder goroutine (and the server process) keeps running.
func TestForwarderPassPanicIsRecovered(t *testing.T) {
	f := &Forwarder{} // no store: Pass dereferences a nil DB and panics
	err := f.passSafely(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		t.Fatal("a panicking pass reported no error")
	}
	if f.Panics() != 1 {
		t.Fatalf("panics = %d, want 1", f.Panics())
	}
}
