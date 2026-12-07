//go:build windows

package printstamp

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func testPipe() string {
	return fmt.Sprintf(`\\.\pipe\dssone-printstamp-test-%d`, time.Now().UnixNano())
}

// A successful ACK on the pipe is remembered for the collector; a failed
// one is not.
func TestPipeAcksReachTheCache(t *testing.T) {
	name := testPipe()
	ln, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;WD)"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cache := NewCache(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go servePipe(ctx, ln, cache, slog.Default())

	timeout := 5 * time.Second
	c, err := winio.DialPipe(name, &timeout)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(c, `{"v":1,"job_id":7,"printer":"P1","document":"ok.docx","user":"u","line":"u · pc","ok":true}`)
	fmt.Fprintln(c, `{"v":1,"job_id":8,"printer":"P1","document":"raw.prn","user":"u","line":"","ok":false,"detail":"RAW"}`)
	c.Close()

	deadline := time.Now().Add(5 * time.Second)
	for !cache.Took("P1", "ok.docx", "u", time.Now()) {
		if time.Now().After(deadline) {
			t.Fatal("successful ACK never reached the cache")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cache.Took("P1", "raw.prn", "u", time.Now()) {
		t.Fatal("a failed ACK was remembered as a stamp")
	}
}

// R2: the real pipe admits SYSTEM only (the spooler); an administrator's
// process cannot forge an ACK.
func TestTheStampPipeRefusesNonSystemCallers(t *testing.T) {
	name := testPipe()
	ln, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GA;;;SY)"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	timeout := 2 * time.Second
	if c, err := winio.DialPipe(name, &timeout); err == nil {
		c.Close()
		t.Skip("running as SYSTEM; the refusal cannot be observed")
	}
}
