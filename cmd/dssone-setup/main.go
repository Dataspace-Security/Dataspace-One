// Command dssone-setup is the Windows installer a person downloads and
// double-clicks: DSSOneSetup.exe. It carries the agent MSI inside it and,
// stamped in by the server at download, the workspace's enrolment code
// (internal/installtag), so nothing is typed and no command line is used.
//
// Its manifest asks Windows for administrator rights (the usual prompt, before
// it starts; scripts/winres.sh), it says which organisation the computer will
// join, installs the MSI with the code, and says whether that worked. Built as
// a GUI program (-H windowsgui), with version information, that manifest and
// the product icon, by scripts/build-setup-exe.sh, after the MSI it embeds.
package main

import "embed"

// payload holds DataspaceOneAgent.msi in a release build.
//
//go:embed payload
var payload embed.FS

// Stamped at link time.
var version = "0.0.0-dev"
