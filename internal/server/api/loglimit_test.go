package api

import (
	"testing"
	"time"
)

func TestLogLimiterLetsOneLineAMinuteThrough(t *testing.T) {
	var l logLimiter
	t0 := time.Unix(1_000_000, 0)
	if ok, n := l.allow(t0); !ok || n != 0 {
		t.Fatalf("first = %v %d, want logged", ok, n)
	}
	for i := 1; i <= 3; i++ {
		if ok, _ := l.allow(t0.Add(time.Duration(i) * time.Second)); ok {
			t.Fatalf("line %d inside the minute was logged", i)
		}
	}
	if ok, n := l.allow(t0.Add(time.Minute)); !ok || n != 3 {
		t.Fatalf("after the minute = %v %d, want logged with 3 held back", ok, n)
	}
}
