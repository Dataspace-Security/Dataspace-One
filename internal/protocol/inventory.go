package protocol

import "time"

// SoftwareItem is one installed application or package, as the agent found it.
type SoftwareItem struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Publisher string `json:"publisher,omitempty"`
}

// SoftwareReport is everything installed on a device, as of one collection.
//
// Unlike a discovery scan's findings, this is never batched across multiple
// requests and carries no generation. Listing installed software is a single,
// fast, in-memory operation -- a registry read, a package manager query -- not
// a filesystem walk that can run for hours, so there is no "the scan is still
// in progress" state for a generation to distinguish. One report is one
// complete snapshot, and the server replaces what it held for this device with
// exactly what this report says, in the same request.
type SoftwareReport struct {
	SentAt time.Time      `json:"sent_at"`
	Items  []SoftwareItem `json:"items"`
}

// SoftwareReportAck acknowledges a report.
type SoftwareReportAck struct {
	Accepted int `json:"accepted"`
	// Retired is how many previously known entries this report's completeness
	// removed -- software the device no longer has installed.
	Retired int `json:"retired,omitempty"`
}
