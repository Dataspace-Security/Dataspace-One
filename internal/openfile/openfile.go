// Package openfile opens a file the encrypt verdict encrypted (.dssenc)
// through the running agent, as the person who asked: the command line's
// `dssone-agent open` and the double-click handler `dssone-session open`.
package openfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent"
	"github.com/dataspace-security/dssone/internal/filecrypt"
)

// OpenFile opens the one named file and returns where the original was
// written. With unique, an existing file of that name is kept and the result
// gets a numbered name instead ("report (2).pdf"): a second double-click must
// not fail.
func OpenFile(names []string, outPath, socket string, unique bool) (string, error) {
	if len(names) != 1 {
		return "", errors.New("usage: dssone-agent open <file.dssenc> [-o <output>] [-launch]")
	}
	path := names[0]
	if socket == "" {
		return "", errors.New("opening encrypted files is not available on this system yet")
	}
	in, err := os.Open(path) // #nosec G304 -- the file the person asked to open
	if err != nil {
		return "", err
	}
	defer in.Close()
	dir := filepath.Dir(path)
	if outPath != "" {
		dir = filepath.Dir(outPath)
	}
	tmp, err := os.CreateTemp(dir, ".dssone-open-*")
	if err != nil {
		return "", err
	}
	name, err := agent.OpenEncrypted(socket, in, tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	dest := outPath
	if dest == "" {
		dest = strings.TrimSuffix(path, filecrypt.Extension)
		if dest == path || filepath.Base(dest) == "" {
			dest = filepath.Join(dir, filepath.Base(name))
		}
	}
	if _, err := os.Lstat(dest); err == nil {
		if !unique {
			_ = os.Remove(tmp.Name())
			return "", fmt.Errorf("%s already exists; choose another name with -o", dest)
		}
		dest = FreeName(dest)
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return dest, nil
}

// FreeName is the first "name (n).ext" beside path that does not exist.
func FreeName(path string) string {
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(path, ext)
	for n := 2; n < 10000; n++ {
		p := fmt.Sprintf("%s (%d)%s", base, n, ext)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return p
		}
	}
	return path
}
