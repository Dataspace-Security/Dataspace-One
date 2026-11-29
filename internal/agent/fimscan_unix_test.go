//go:build unix

package agent

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// M7: the FIM sensitive scan refuses a FIFO at once rather than waiting for
// a writer while the monitor holds its lock.
func TestScanForFIMDoesNotBlockOnAFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "drop")
	if err := syscall.Mkfifo(fifo, 0o666); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan struct{})
	go func() {
		if got := (&Agent{}).scanForFIM(fifo); got != nil {
			t.Errorf("scanned a FIFO: %v", got)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scanForFIM blocked on a FIFO")
	}
}
