package logring

import (
	"log/slog"
	"strings"
	"testing"
)

func TestRingKeepsNewestInOrder(t *testing.T) {
	r := New(3)
	for _, s := range []string{"a", "b", "c", "d"} {
		r.Add(s)
	}
	if got := strings.Join(r.Lines(), ","); got != "b,c,d" {
		t.Fatalf("lines = %s", got)
	}
}

func TestHandlerTeesRecords(t *testing.T) {
	r := New(10)
	log := slog.New(NewHandler(slog.DiscardHandler, r)).With("component", "api")
	log.Info("hello", "n", 1)
	lines := r.Lines()
	if len(lines) != 1 || !strings.Contains(lines[0], `"msg":"hello"`) || !strings.Contains(lines[0], `"component":"api"`) {
		t.Fatalf("lines = %v", lines)
	}
}
