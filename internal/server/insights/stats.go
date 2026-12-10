// Package insights is the intelligence plane's deterministic analytics (PRD
// Part H, P3): exposure-aware patch prioritisation, behaviour baselines,
// risk-based remediation proposals, data-at-rest exposure, platform
// anomalies, fleet optimisation, compliance evidence and executive trends.
//
// # What this package is not
//
// It is not generative AI and calls no model, local or remote: every number
// here is arithmetic over the workspace's own records -- medians, median
// absolute deviations, a least-squares line -- that a reader can redo by
// hand from the explanation shown beside it. Part W (generative features) is
// a separate plane.
//
// It is not enforcement either (the three-plane rule). Nothing here decides
// a verdict, changes a policy or runs an action. The most it does is write a
// finding for a person to read, or file a draft proposal that the approval
// engine then holds until someone with the right to decide says yes (Rule
// 14). A behaviour indicator is an indicator for human review only (Rule
// 23): it raises no incident, changes no risk score and blocks nothing.
package insights

import (
	"math"
	"sort"
)

// madScale turns a median absolute deviation into an estimate of the
// standard deviation for normally distributed data (1 / Phi^-1(3/4)), so a
// robust z of 3.5 means roughly what a classic z of 3.5 would.
const madScale = 1.4826

// Median is the middle value of xs (the mean of the two middle values for an
// even count); 0 for none. xs is not modified.
func Median(xs []float64) float64 {
	n := len(xs)
	if n == 0 {
		return 0
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// MAD is the median absolute deviation from the median.
func MAD(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	m := Median(xs)
	d := make([]float64, len(xs))
	for i, x := range xs {
		d[i] = math.Abs(x - m)
	}
	return Median(d)
}

// Baseline is a robust summary of a history: its median and its spread.
type Baseline struct {
	Median float64 `json:"median"`
	MAD    float64 `json:"mad"`
	// N is how many observations it was built from. A baseline from three
	// days says much less than one from twenty-eight, and the console
	// shows it.
	N int `json:"n"`
}

// NewBaseline summarises xs.
func NewBaseline(xs []float64) Baseline {
	return Baseline{Median: Median(xs), MAD: MAD(xs), N: len(xs)}
}

// RobustZ is how many robust standard deviations x sits from the baseline.
//
// A history that never varies has a MAD of zero, and dividing by it would
// call any change at all infinitely unusual. The spread is therefore floored
// at floor (in the metric's own unit) and at a tenth of the median, so ten
// files against a steady nine is a small step and not an alarm.
func (b Baseline) RobustZ(x, floor float64) float64 {
	spread := b.MAD * madScale
	if s := math.Abs(b.Median) * 0.1; spread < s {
		spread = s
	}
	if spread < floor {
		spread = floor
	}
	if spread <= 0 {
		spread = 1
	}
	return (x - b.Median) / spread
}

// SeasonalKey is a slot of the week: weekday 0 (Sunday) .. 6 and hour 0..23.
type SeasonalKey struct {
	Weekday int
	Hour    int
}

// Seasonal is a baseline per hour of the week, with fallbacks.
//
// People keep weekly rhythms: Monday morning is busy, Sunday night is not.
// Comparing Sunday 23:00 with the all-week median would flag every weekend
// worker and miss a Monday spike. With four weeks of history each slot of the
// week has only four observations, so a slot falls back to its hour across
// all days when it has fewer than MinSlot, and to the whole history when the
// hour does too.
type Seasonal struct {
	slot    map[SeasonalKey]Baseline
	hour    map[int]Baseline
	overall Baseline
}

// MinSlot is the fewest observations a week slot needs to stand on its own.
const MinSlot = 3

// NewSeasonal builds the per-slot baselines from observations. Missing hours
// must be passed as zeros by the caller when absence is meaningful (an hour
// with no activity is an observation of zero, not a gap).
func NewSeasonal(obs map[SeasonalKey][]float64) Seasonal {
	s := Seasonal{slot: map[SeasonalKey]Baseline{}, hour: map[int]Baseline{}}
	byHour := map[int][]float64{}
	var all []float64
	for k, xs := range obs {
		s.slot[k] = NewBaseline(xs)
		byHour[k.Hour] = append(byHour[k.Hour], xs...)
		all = append(all, xs...)
	}
	for h, xs := range byHour {
		s.hour[h] = NewBaseline(xs)
	}
	s.overall = NewBaseline(all)
	return s
}

// For is the baseline to compare an observation in slot k with, and which
// level of the fallback it came from ("week slot", "hour of day", "all hours").
func (s Seasonal) For(k SeasonalKey) (Baseline, string) {
	if b, ok := s.slot[k]; ok && b.N >= MinSlot {
		return b, "week slot"
	}
	if b, ok := s.hour[k.Hour]; ok && b.N >= MinSlot {
		return b, "hour of day"
	}
	return s.overall, "all hours"
}

// ChangePoint is a sustained shift in a series' level.
type ChangePoint struct {
	// Index is the first observation of the new level.
	Index  int     `json:"index"`
	Before float64 `json:"before"` // median before
	After  float64 `json:"after"`  // median from Index on
	// Score is the shift in robust standard deviations (pooled).
	Score float64 `json:"score"`
}

// DetectChangePoint finds the single most convincing level shift in xs, if
// there is one. The split is the one that leaves the two sides tightest
// around their own medians (the least total absolute deviation, with at
// least minSeg points on each side); the shift is then the difference of
// the two medians in robust standard deviations, pooled over both sides.
// It returns false when that shift does not reach threshold.
//
// One shift, not several, on purpose: "this person's daily volume moved from
// about 20 files to about 300 on the 14th and stayed there" is a sentence a
// reviewer can check against the chart; a segmentation into five regimes is
// not. Medians rather than means, so a single huge day does not make a shift.
func DetectChangePoint(xs []float64, minSeg int, threshold, floor float64) (ChangePoint, bool) {
	if minSeg < 2 {
		minSeg = 2
	}
	bestI, bestCost := -1, math.Inf(1)
	for i := minSeg; i <= len(xs)-minSeg; i++ {
		mb, ma := Median(xs[:i]), Median(xs[i:])
		var cost float64
		for j, x := range xs {
			if j < i {
				cost += math.Abs(x - mb)
			} else {
				cost += math.Abs(x - ma)
			}
		}
		if cost < bestCost {
			bestI, bestCost = i, cost
		}
	}
	if bestI < 0 {
		return ChangePoint{}, false
	}
	mb, ma := Median(xs[:bestI]), Median(xs[bestI:])
	res := make([]float64, 0, len(xs))
	for j, x := range xs {
		if j < bestI {
			res = append(res, math.Abs(x-mb))
		} else {
			res = append(res, math.Abs(x-ma))
		}
	}
	pooled := Baseline{Median: mb, MAD: Median(res), N: len(xs)}
	z := pooled.RobustZ(ma, floor)
	if math.Abs(z) < threshold {
		return ChangePoint{}, false
	}
	return ChangePoint{Index: bestI, Before: mb, After: ma, Score: z}, true
}

// Line is a least-squares straight line y = Intercept + Slope*x.
type Line struct {
	Slope     float64 `json:"slope"`
	Intercept float64 `json:"intercept"`
	// R2 is how much of the variation the line explains, 0..1. A forecast
	// from a line with an R2 of 0.1 is a guess, and the console says so.
	R2 float64 `json:"r2"`
	N  int     `json:"n"`
}

// At is the line's value at x.
func (l Line) At(x float64) float64 { return l.Intercept + l.Slope*x }

// FitLine fits ys against xs by ordinary least squares. With fewer than two
// points, or every x the same, the line is flat through the mean.
func FitLine(xs, ys []float64) Line {
	n := len(xs)
	if len(ys) < n {
		n = len(ys)
	}
	if n == 0 {
		return Line{}
	}
	var sx, sy float64
	for i := 0; i < n; i++ {
		sx += xs[i]
		sy += ys[i]
	}
	mx, my := sx/float64(n), sy/float64(n)
	var sxx, sxy, syy float64
	for i := 0; i < n; i++ {
		dx, dy := xs[i]-mx, ys[i]-my
		sxx += dx * dx
		sxy += dx * dy
		syy += dy * dy
	}
	if sxx == 0 {
		return Line{Intercept: my, N: n}
	}
	slope := sxy / sxx
	l := Line{Slope: slope, Intercept: my - slope*mx, N: n}
	if syy > 0 {
		l.R2 = (sxy * sxy) / (sxx * syy)
	} else {
		l.R2 = 1
	}
	return l
}

// FitSeries fits ys against their index 0..n-1.
func FitSeries(ys []float64) Line {
	xs := make([]float64, len(ys))
	for i := range xs {
		xs[i] = float64(i)
	}
	return FitLine(xs, ys)
}

// Crossing is how many steps after the last observation (index n-1) the line
// reaches target, and whether it ever does going forward. A line moving away
// from the target, or flat and not on it, never reaches it.
func (l Line) Crossing(lastIndex int, target float64) (float64, bool) {
	now := l.At(float64(lastIndex))
	if l.Slope == 0 {
		return 0, now == target
	}
	steps := (target - now) / l.Slope
	if steps < 0 {
		return 0, false
	}
	return steps, true
}

// Round1 rounds to one decimal, for figures shown to a person.
func Round1(v float64) float64 { return math.Round(v*10) / 10 }

// Round2 rounds to two decimals.
func Round2(v float64) float64 { return math.Round(v*100) / 100 }
