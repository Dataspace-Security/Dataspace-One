package insights

import (
	"math"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestMedianAndMAD(t *testing.T) {
	if Median(nil) != 0 || MAD(nil) != 0 {
		t.Fatal("empty")
	}
	if got := Median([]float64{5, 1, 3}); got != 3 {
		t.Fatalf("odd median = %v", got)
	}
	if got := Median([]float64{4, 1, 3, 2}); got != 2.5 {
		t.Fatalf("even median = %v", got)
	}
	xs := []float64{1, 2, 3, 4, 100}
	// Median 3; deviations 2,1,0,1,97 -> median 1. The outlier moves neither.
	if Median(xs) != 3 || MAD(xs) != 1 {
		t.Fatalf("robust to outlier: median %v mad %v", Median(xs), MAD(xs))
	}
	// The input is not reordered.
	if xs[4] != 100 {
		t.Fatal("input mutated")
	}
}

func TestRobustZFloors(t *testing.T) {
	steady := NewBaseline([]float64{9, 9, 9, 9, 9})
	// MAD 0: spread floored at a tenth of the median (0.9), not zero.
	if z := steady.RobustZ(10, 0); !near(z, 1/0.9) {
		t.Fatalf("steady z = %v", z)
	}
	// An explicit floor wins when larger.
	if z := steady.RobustZ(19, 5); !near(z, 2) {
		t.Fatalf("floored z = %v", z)
	}
	b := NewBaseline([]float64{10, 12, 8, 11, 9})
	// median 10, MAD 1, spread 1.4826 floored to 1 (a tenth of 10)? 1.4826 > 1.
	if z := b.RobustZ(10+3*madScale, 0); !near(z, 3) {
		t.Fatalf("z = %v", z)
	}
	if b.N != 5 {
		t.Fatal("n")
	}
}

func TestSeasonalFallsBack(t *testing.T) {
	obs := map[SeasonalKey][]float64{
		{Weekday: 1, Hour: 9}: {10, 12, 11, 13},
		{Weekday: 2, Hour: 9}: {1},
		{Weekday: 0, Hour: 3}: {0},
	}
	s := NewSeasonal(obs)
	if b, lvl := s.For(SeasonalKey{1, 9}); lvl != "week slot" || b.Median != 11.5 {
		t.Fatalf("slot = %v %s", b, lvl)
	}
	// Tuesday 9:00 has one observation; the hour across days has five.
	if b, lvl := s.For(SeasonalKey{2, 9}); lvl != "hour of day" || b.N != 5 {
		t.Fatalf("hour = %v %s", b, lvl)
	}
	// Nothing at 3:00 beyond one zero: the whole history.
	if b, lvl := s.For(SeasonalKey{0, 3}); lvl != "all hours" || b.N != 6 {
		t.Fatalf("overall = %v %s", b, lvl)
	}
}

func TestDetectChangePoint(t *testing.T) {
	series := []float64{20, 22, 19, 21, 20, 23, 18, 21, 300, 310, 290, 305, 298}
	cp, ok := DetectChangePoint(series, 3, 6, 1)
	if !ok || cp.Index != 8 || cp.Before != 20.5 || cp.After != 300 {
		t.Fatalf("change point = %+v %v", cp, ok)
	}
	// A single spike is not a sustained shift.
	spike := []float64{20, 22, 19, 21, 20, 400, 21, 20, 19, 22, 20}
	if cp, ok := DetectChangePoint(spike, 3, 6, 1); ok {
		t.Fatalf("spike called a shift: %+v", cp)
	}
	if _, ok := DetectChangePoint([]float64{1, 2}, 3, 1, 1); ok {
		t.Fatal("too short")
	}
}

func TestFitLineAndForecast(t *testing.T) {
	l := FitSeries([]float64{10, 12, 14, 16})
	if !near(l.Slope, 2) || !near(l.Intercept, 10) || !near(l.R2, 1) || l.N != 4 {
		t.Fatalf("line = %+v", l)
	}
	if !near(l.At(5), 20) {
		t.Fatal("at")
	}
	// From 16 at index 3, reaching 30 takes 7 more steps.
	if steps, ok := l.Crossing(3, 30); !ok || !near(steps, 7) {
		t.Fatalf("crossing = %v %v", steps, ok)
	}
	// Moving away from the target never reaches it.
	if _, ok := l.Crossing(3, 0); ok {
		t.Fatal("moving away reached target")
	}
	flat := FitSeries([]float64{5, 5, 5})
	if flat.Slope != 0 || flat.R2 != 1 {
		t.Fatalf("flat = %+v", flat)
	}
	if _, ok := flat.Crossing(2, 6); ok {
		t.Fatal("flat line reached a different target")
	}
	if one := FitSeries([]float64{7}); one.Intercept != 7 || one.Slope != 0 {
		t.Fatalf("one point = %+v", one)
	}
	// A noisy series has a low R2.
	noisy := FitSeries([]float64{1, 9, 2, 8, 3, 7, 1, 9})
	if noisy.R2 > 0.2 {
		t.Fatalf("noisy r2 = %v", noisy.R2)
	}
}
