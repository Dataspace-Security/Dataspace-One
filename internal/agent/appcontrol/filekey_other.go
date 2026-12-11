//go:build !unix && !windows

package appcontrol

import "os"

// fileKey is unknown here: nothing is cached.
func fileKey(*os.File) (FileKey, bool) { return FileKey{}, false }
