// Package fileowner names the owner of a file as the operating system records
// it, for the owner policy condition and label history (PRD 3.2, 1.4).
//
// Windows: the owner SID in the file's security descriptor, as DOMAIN\name.
// Linux and macOS: the owning uid, as the login name, or the number when the
// system has no name for it. A file that cannot be read for its owner -- gone,
// on a filesystem that does not record one -- is "", which is unknown to the
// evaluator and matches no owner condition.
package fileowner

import (
	"sync"
)

// cache holds names already resolved: resolving an account is a directory
// lookup on Windows and an /etc/passwd or directory-service read elsewhere,
// and the owners of the files one person works on are few.
var cache sync.Map // key string (uid or SID) -> name

// Lookup returns the owner of path, "" when it cannot tell.
func Lookup(path string) string {
	if path == "" {
		return ""
	}
	return lookup(path)
}

func cached(key string, resolve func() string) string {
	if v, ok := cache.Load(key); ok {
		return v.(string)
	}
	name := resolve()
	cache.Store(key, name)
	return name
}
