// Package usernote writes the short notes the agent leaves for a person
// beside their files (a file was quarantined, moved to a secure folder).
//
// The agent runs as root / SYSTEM and the folder the note goes into is the
// user's, so the note is never written through an existing name: a person
// could plant "report.pdf.quarantined.txt -> /etc/shadow" before the
// verdict. Write creates the note exclusively (O_CREAT|O_EXCL|O_NOFOLLOW on
// Linux and macOS, CREATE_NEW on a reparse point itself on Windows), never
// truncates anything, falls back to a unique sibling name when the name is
// taken, and on Linux and macOS hands the note to the owner of the file it
// is about (fchown on the open descriptor, so no path is followed twice).
package usernote

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Mode is the note's permission: readable by the person it is for.
const Mode os.FileMode = 0o644

// maxSiblings bounds the " (2)", " (3)" ... names tried when the note's
// name is already taken.
const maxSiblings = 20

// ErrTaken is returned when the note's name and every sibling name tried
// already exist; nothing was written.
var ErrTaken = errors.New("usernote: the note's name and its alternatives are all taken")

// Write creates a new file at path (or a unique sibling of it) holding
// data, and returns the path written. owner, when non-nil, is the FileInfo
// (from Lstat/Stat) of the file the note is about; the note is given that
// file's owner where the OS supports it. An existing path -- file, symlink,
// anything -- is never opened, followed or truncated.
func Write(path string, data []byte, owner os.FileInfo) (string, error) {
	for i := 1; i <= maxSiblings; i++ {
		p := sibling(path, i)
		err := create(p, data, owner)
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	return "", ErrTaken
}

// sibling is path for i == 1, else path with " (i)" before its extension.
func sibling(path string, i int) string {
	if i == 1 {
		return path
	}
	dir, base := filepath.Split(path)
	ext := filepath.Ext(base)
	return dir + fmt.Sprintf("%s (%d)%s", strings.TrimSuffix(base, ext), i, ext)
}
