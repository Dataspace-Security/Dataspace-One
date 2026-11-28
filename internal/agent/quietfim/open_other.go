//go:build !unix

package quietfim

import "os"

// OpenRegular opens path for reading only if it is a regular file: not a
// symlink or other reparse point, checked before opening, and the file
// opened must be the very file that was checked (a link swapped in between
// is followed by Open, and refused here). There are no FIFOs in a Windows
// filesystem to block on.
func OpenRegular(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(before, fi) {
		f.Close()
		return nil, errNotRegular
	}
	return f, nil
}
