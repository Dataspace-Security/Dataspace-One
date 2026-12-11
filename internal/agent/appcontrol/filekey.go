package appcontrol

import (
	"io"
	"os"
)

// FileKey names one version of one file for the hash and identity caches.
// A path, size and modification time is not enough: whoever can write the
// file can put the old mtime back (touch -r) after changing its content, and
// a cached "allowed" or "signed by X" would then vouch for code it never
// saw. The key is the file's identity on its volume (device + inode, or the
// volume serial + file index on Windows) together with its change time,
// which the kernel sets on every write and a user cannot set (Linux, macOS).
type FileKey struct {
	Dev, Ino     uint64
	Ctime, Mtime int64 // nanoseconds
	Size         int64
}

// keyer is a reader that can name the file behind it (the fanotify
// event's descriptor on Linux).
type keyer interface {
	FileKey() (FileKey, bool)
}

// readerKey is the FileKey of what r reads, when it can tell.
func readerKey(r io.Reader) (FileKey, bool) {
	switch v := r.(type) {
	case keyer:
		return v.FileKey()
	case *os.File:
		return fileKey(v)
	}
	return FileKey{}, false
}

// pathKey opens exe and keys the file opened.
func pathKey(exe string) (FileKey, bool) {
	f, err := os.Open(exe) // #nosec G304 -- an executable being decided, read for its identity
	if err != nil {
		return FileKey{}, false
	}
	defer f.Close()
	return fileKey(f)
}
