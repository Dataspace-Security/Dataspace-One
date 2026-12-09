// Package docs embeds the documents the server ships inside its own binary.
//
// A Go embed pattern cannot reach outside its package directory, and the
// release notes belong beside the rest of the documentation rather than in a
// server package -- a person editing them should find them where every other
// document lives. So the one-line package sits here, with the file.
package docs

import "embed"

// ReleasesMD is docs/RELEASES.md: what changed in each build, in the format
// internal/server/releases parses.
//
//go:embed RELEASES.md
var ReleasesMD string

// TrustFS is docs/trust: the operator-maintained data behind the public trust
// page (internal/server/trust loads and checks it).
//
//go:embed trust/trust.json trust/subprocessors.json trust/advisories.json
var TrustFS embed.FS

// ThreatModelMD is docs/THREAT_MODEL.md, shown read-only in the console
// (internal/server/threatmodel parses it), so the page is always the document
// engineering reviews in pull requests.
//
//go:embed THREAT_MODEL.md
var ThreatModelMD string
