package collector

import (
	"context"
	"testing"
	"time"
)

// Tag names the collector on what it forwards, and leaves alone a source the
// producer already set.
func TestTagStampsSource(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in, out := make(chan Observation, 2), make(chan Observation, 2)
	done := make(chan struct{})
	go func() { Tag(ctx, "filewatch", in, out); close(done) }()

	in <- Observation{Channel: "file"}
	in <- Observation{Channel: "file", Source: "shim"}
	close(in)
	<-done

	first, second := <-out, <-out
	if first.Source != "filewatch" || second.Source != "shim" {
		t.Fatalf("sources %q, %q", first.Source, second.Source)
	}
	if first.OccurredAt.IsZero() || time.Since(first.OccurredAt) > time.Minute {
		t.Fatal("forwarded observation lost its timestamp")
	}
}
