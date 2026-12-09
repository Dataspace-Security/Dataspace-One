package risk

import (
	"fmt"
	"sort"
)

// Insider-risk indicators (PRD 4 and 5).
//
// Rule 23 governs everything in this file: these are indicators for a person
// to review, never verdicts. Nothing here blocks, disciplines or reports
// anyone; a detector firing opens a row in a review queue and, through the
// repeat-offender factor, can raise an incident's score -- which changes what
// the product does only where an administrator wrote a policy condition on
// risk. The wording below ("unusual for this person", "an indicator") is the
// wording the console shows, on purpose.

// Detector names, as stored in risk_anomalies.detector (0552).
const (
	DetectorBulkCopy  = "bulk_copy"
	DetectorUSBVolume = "usb_volume"
	DetectorPrinting  = "printing"
	DetectorDownloads = "downloads"
)

// Detector describes one anomaly detector for the console.
type Detector struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Unit        string `json:"unit"`
	Description string `json:"description"`
}

// Detectors is every anomaly detector, in the order the console lists them.
var Detectors = []Detector{
	{DetectorBulkCopy, "Bulk copy", "events",
		"File copies to removable media, shares, archives, cloud sync or Bluetooth in a day, against this person's own 14-day median."},
	{DetectorUSBVolume, "Unusual USB volume", "megabytes",
		"Megabytes written to USB and removable media in a day, against this person's own 14-day median."},
	{DetectorPrinting, "Unusual printing", "events",
		"Print jobs in a day, against this person's own 14-day median."},
	{DetectorDownloads, "Unusual downloads", "events",
		"Files saved into a Downloads folder in a day, against this person's own 14-day median."},
}

// KnownDetector reports whether name is a detector.
func KnownDetector(name string) bool {
	for _, d := range Detectors {
		if d.Name == name {
			return true
		}
	}
	return false
}

// BaselineDays is how many days before today a baseline is taken over.
const BaselineDays = 14

// AnomalyInput is one person's activity on one detector.
type AnomalyInput struct {
	// Today is the value for the day being checked.
	Today float64
	// Prior are the values of the BaselineDays days before it; missing days
	// are zero (a quiet day is a real day of baseline).
	Prior []float64
	// Multiplier and MinValue are the tenant's thresholds: the day must be
	// at least Multiplier times the baseline and at least MinValue.
	Multiplier float64
	MinValue   float64
}

// Anomaly is the verdict on one input: whether it fired, the baseline it was
// measured against, and the sentence the console shows.
type Anomaly struct {
	Fired    bool
	Baseline float64
	Reason   string
}

// Median of values, with missing days up to n counted as zero.
func Median(values []float64, n int) float64 {
	if n <= 0 {
		return 0
	}
	all := make([]float64, n)
	copy(all, values)
	sort.Float64s(all)
	mid := n / 2
	if n%2 == 0 {
		return (all[mid-1] + all[mid]) / 2
	}
	return all[mid]
}

// DetectAnomaly compares a day against the person's own baseline. A baseline
// below one is treated as one, so a person who never does a thing is not
// flagged for doing it a few times -- only for doing it MinValue times or
// more. The thresholds are the tenant's; defaults are 3x and 20.
func DetectAnomaly(in AnomalyInput) Anomaly {
	if in.Multiplier <= 0 {
		in.Multiplier = 3
	}
	base := Median(in.Prior, BaselineDays)
	floor := base
	if floor < 1 {
		floor = 1
	}
	if in.Today < in.MinValue || in.Today < in.Multiplier*floor {
		return Anomaly{Baseline: base}
	}
	return Anomaly{Fired: true, Baseline: base, Reason: fmt.Sprintf(
		"%.0f today against a usual %.0f a day for this person: unusual for them, which is an indicator to review, not a finding",
		in.Today, base)}
}

// repeatPoints is the repeat-offender factor: a person whose incidents over
// the tenant's window reached its threshold. Ten points, the weight of the
// other "pattern" factors; it raises a band, it does not decide anything.
func repeatPoints(incidents, threshold, windowDays int) (int, string) {
	if threshold <= 0 || incidents < threshold {
		return 0, ""
	}
	return 10, fmt.Sprintf("%d incidents for this person in the last %d days (a repeat pattern to review)", incidents, windowDays)
}
