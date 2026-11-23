// Package outlookaddin embeds the DSS ONE Outlook add-in so the server can
// serve it from its own origin -- which is what Office requires of an add-in
// (one HTTPS origin, listed in the manifest's AppDomains) and what keeps the
// add-in's posts to /api/v1/mail/check same-origin.
//
// A Go embed pattern cannot reach outside its package directory, and the
// add-in belongs with the rest of the web clients, so the one-file package
// sits here beside it, the way docs/embed.go does for the release notes.
package outlookaddin

import "embed"

// Files are the add-in's pages, script and icons, served under
// /api/v1/mail/addin/assets/ (internal/server/api/mail_addin.go).
//
//go:embed commands.html taskpane.html launchevent.js taskpane.js assets/*.png
var Files embed.FS

// Manifest is the manifest template: {{ORIGIN}} and {{TOKEN}} are filled
// when an administrator issues a token.
//
//go:embed manifest.xml
var Manifest string
