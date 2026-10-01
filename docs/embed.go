// Package docs embeds the documents the server ships inside its own binary.
//
// A Go embed pattern cannot reach outside its package directory, and the
// release notes belong beside the rest of the documentation rather than in a
// server package -- a person editing them should find them where every other
// document lives. So the one-line package sits here, with the file.
package docs

import _ "embed"

// ReleasesMD is docs/RELEASES.md: what changed in each build, in the format
// internal/server/releases parses.
//
//go:embed RELEASES.md
var ReleasesMD string
