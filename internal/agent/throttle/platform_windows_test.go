//go:build windows

package throttle

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestWTSIdleReadsTheLayout(t *testing.T) {
	b := make([]byte, wtsInfoSize)
	binary.LittleEndian.PutUint64(b[wtsInfoLastInput:], 1_000_000_000)
	binary.LittleEndian.PutUint64(b[wtsInfoCurrentTime:], 1_000_000_000+3*60*10_000_000)
	if d, ok := wtsIdle(b); !ok || d != 3*time.Minute {
		t.Fatalf("got %v %v, want 3m true", d, ok)
	}
	// Windows leaves last input zero for some console sessions: unknown.
	binary.LittleEndian.PutUint64(b[wtsInfoLastInput:], 0)
	if _, ok := wtsIdle(b); ok {
		t.Fatal("zero last input read as known")
	}
}
