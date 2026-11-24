package procstat

import (
	"errors"
	"runtime"
	"testing"
	"time"
)

func TestMeterComputesPercentOfOneCore(t *testing.T) {
	clock := time.Unix(0, 0)
	cpu := time.Duration(0)
	read := func() (Sample, error) { return Sample{CPU: cpu, RSS: 42 << 20}, nil }
	m := newMeter(read, func() time.Time { return clock })

	// 300 ms of CPU over 60 s of wall time is 0.5% of one core.
	clock, cpu = clock.Add(60*time.Second), 300*time.Millisecond
	pct, rss, ok := m.Read()
	if !ok || rss != 42<<20 {
		t.Fatalf("read = %v, %d, %v", pct, rss, ok)
	}
	if pct < 0.499 || pct > 0.501 {
		t.Errorf("cpu = %.4f%%, want 0.5%%", pct)
	}

	// The next reading covers only the next interval.
	clock, cpu = clock.Add(10*time.Second), cpu+5*time.Second
	if pct, _, _ := m.Read(); pct < 49.9 || pct > 50.1 {
		t.Errorf("cpu = %.2f%%, want 50%%", pct)
	}
}

func TestMeterReportsFailure(t *testing.T) {
	m := newMeter(func() (Sample, error) { return Sample{}, errors.New("no") }, time.Now)
	if _, _, ok := m.Read(); ok {
		t.Error("a failed read reported ok")
	}
}

func TestSelfOnThisPlatform(t *testing.T) {
	switch runtime.GOOS {
	case "linux", "windows", "darwin":
	default:
		t.Skip("only the agent's platforms are expected to work")
	}
	s, err := Self()
	if err != nil {
		t.Fatal(err)
	}
	// Burn a little CPU and check the counter moves.
	deadline := time.Now().Add(80 * time.Millisecond)
	for time.Now().Before(deadline) {
	}
	s2, err := Self()
	if err != nil {
		t.Fatal(err)
	}
	if s2.CPU <= s.CPU {
		t.Errorf("cpu time did not advance: %v then %v", s.CPU, s2.CPU)
	}
	if runtime.GOOS != "darwin" && s2.RSS < 1<<20 {
		t.Errorf("rss = %d bytes, implausibly small", s2.RSS)
	}
}
