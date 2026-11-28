//go:build !linux && !darwin

package quietfim

import "io/fs"

// fileOwner is not read on this OS: a Windows owner needs the file's
// security descriptor, which this polling monitor does not open. The change
// is reported without one rather than with a guess.
func fileOwner(fs.FileInfo) string { return "" }
