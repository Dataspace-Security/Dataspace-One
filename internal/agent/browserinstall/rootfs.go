package browserinstall

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// RootFS is the real file system, optionally under Root: the machine's own
// paths when Root is empty, and the same paths inside a test directory when
// it is not.
type RootFS struct{ Root string }

func (r RootFS) path(name string) string {
	if r.Root == "" {
		return name
	}
	return filepath.Join(r.Root, filepath.FromSlash(name))
}

func (r RootFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(r.path(name)) }

// WriteFile writes beside the target and renames over it, so a browser
// starting at that moment reads the old file or the new one, never half of
// one. World-readable: the browser reading it runs as the signed-in user.
func (r RootFS) WriteFile(name string, data []byte) error {
	p := r.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { // #nosec G301 -- browser policy directories must be readable by the browser running as the user
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".dssone-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil { // #nosec G302 -- browser policy files must be readable by the browser running as the user
		return err
	}
	return os.Rename(tmp.Name(), p)
}

func (r RootFS) Remove(name string) error {
	if err := os.Remove(r.path(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (r RootFS) Exists(name string) bool {
	info, err := os.Stat(r.path(name))
	return err == nil && info.Mode().IsRegular()
}

func (r RootFS) ReadDir(name string) ([]string, error) {
	entries, err := os.ReadDir(r.path(name))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}
