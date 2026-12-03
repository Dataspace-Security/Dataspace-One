package protocol

import (
	"encoding/base64"
	"encoding/json"
)

// VulnRecord is one row of a vulnerability catalogue. Version is the exact
// version string a finding requires the agent to have read.
type VulnRecord struct {
	Product string `json:"product"`
	Version string `json:"version"`
	CVE     string `json:"cve"`
	Title   string `json:"title"`
}

// VulnCatalogue is the signed document. The agent matches Records to software
// it listed itself. The server does not put a network scan or an NVD response
// in this document.
type VulnCatalogue struct {
	Source     string       `json:"source"`
	ImportedAt string       `json:"imported_at"`
	Records    []VulnRecord `json:"records"`
}

// SignedVulnCatalogue is the bytes the agent verifies before it trusts them.
// Payload is the JSON of VulnCatalogue, and Signature covers those exact bytes.
type SignedVulnCatalogue struct {
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"`
}

// VulnFinding is one match the agent reports. Product and Version are the
// strings it read, not a version it was told to assume.
type VulnFinding struct {
	Product string `json:"product"`
	Version string `json:"version"`
	CVE     string `json:"cve"`
	Title   string `json:"title"`
}

// SignVulnCatalogue wraps the exact payload bytes and the signature over them.
func SignVulnCatalogue(payload, signature []byte) SignedVulnCatalogue {
	return SignedVulnCatalogue{
		Payload:   payload,
		Signature: base64.StdEncoding.EncodeToString(signature),
	}
}

// VulnFindingReport replaces the device's findings. An empty list clears them.
type VulnFindingReport struct {
	Findings []VulnFinding `json:"findings"`
}
