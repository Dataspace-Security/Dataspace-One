//go:build windows

package printgate

import "os"

// keepOwner: Windows spool files are not stamped (StampSpoolFile refuses
// their EMF and printer-language formats), so there is nothing to keep.
func keepOwner(string, os.FileInfo) {}
