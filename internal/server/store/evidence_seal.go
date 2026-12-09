package store

import "bytes"

// SealedEvidencePrefix marks events.evidence written sealed under the
// deployment key (ingest seals it when a key is configured). Rows written
// before that, or on a deployment without a key, hold the endpoint's masked
// JSON as it came; readers tell the two apart by this prefix.
var SealedEvidencePrefix = []byte("dssev1:")

// IsSealedEvidence reports whether stored evidence is sealed.
func IsSealedEvidence(b []byte) bool { return bytes.HasPrefix(b, SealedEvidencePrefix) }
