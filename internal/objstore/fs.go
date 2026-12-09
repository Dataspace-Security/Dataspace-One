package objstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// tmpPrefix marks in-flight uploads. List skips them, so a reader never sees a
// half-written object; a crash leaves only a hidden temp file behind.
const tmpPrefix = ".tmp-"

const defaultListLimit = 1000

type fsStore struct {
	root string
}

var _ Store = (*fsStore)(nil)

// NewFS returns a Store rooted at a directory. The directory is created if it
// does not exist.
func NewFS(root string) (Store, error) {
	if root == "" {
		return nil, errors.New("objstore: filesystem root is empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("objstore: resolve root: %w", err)
	}
	abs = filepath.Clean(abs)
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return nil, fmt.Errorf("objstore: create root: %w", err)
	}
	return &fsStore{root: abs}, nil
}

// path maps a key to a file under root. Validation rejects the obvious escapes;
// the prefix check after Join/Clean is the backstop, so a mistake in
// ValidateKey cannot become a path traversal.
func (s *fsStore) path(key string) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	p := filepath.Join(s.root, filepath.FromSlash(key))
	if !strings.HasPrefix(p, s.root+string(os.PathSeparator)) {
		return "", ErrInvalidKey
	}
	return p, nil
}

func (s *fsStore) Put(ctx context.Context, key string, r io.Reader, _ PutOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := s.path(key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("objstore: mkdir: %w", err)
	}
	// Temp file in the same directory so the rename never crosses a filesystem
	// and is atomic: readers see the old object or the new one, never a mix.
	tmp, err := os.CreateTemp(dir, tmpPrefix+"*")
	if err != nil {
		return fmt.Errorf("objstore: create temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := io.Copy(tmp, r); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("objstore: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("objstore: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("objstore: close: %w", err)
	}
	if err := os.Chmod(tmpName, 0o640); err != nil { // #nosec G302 -- stored objects are group-readable for the service group; secrets in them are sealed
		cleanup()
		return fmt.Errorf("objstore: chmod: %w", err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		cleanup()
		return fmt.Errorf("objstore: rename: %w", err)
	}
	return nil
}

func (s *fsStore) Get(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, ObjectInfo{}, err
	}
	p, err := s.path(key)
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ObjectInfo{}, ErrNotFound
		}
		return nil, ObjectInfo{}, fmt.Errorf("objstore: open: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, ObjectInfo{}, fmt.Errorf("objstore: stat: %w", err)
	}
	if st.IsDir() {
		_ = f.Close()
		return nil, ObjectInfo{}, ErrNotFound
	}
	return f, ObjectInfo{Key: key, Size: st.Size(), ModTime: st.ModTime()}, nil
}

func (s *fsStore) Head(ctx context.Context, key string) (ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return ObjectInfo{}, err
	}
	p, err := s.path(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	st, err := os.Stat(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ObjectInfo{}, ErrNotFound
		}
		return ObjectInfo{}, fmt.Errorf("objstore: stat: %w", err)
	}
	if st.IsDir() {
		return ObjectInfo{}, ErrNotFound
	}
	return ObjectInfo{Key: key, Size: st.Size(), ModTime: st.ModTime()}, nil
}

// Delete is idempotent; see Store.
func (s *fsStore) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := s.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("objstore: delete: %w", err)
	}
	s.pruneEmptyDirs(filepath.Dir(p))
	return nil
}

// pruneEmptyDirs removes now-empty directories from dir upward, stopping at
// (and never removing) the store root. os.Remove refuses a non-empty directory,
// so a concurrent Put into the same directory is never harmed; any error ends
// the walk because pruning is best-effort housekeeping.
func (s *fsStore) pruneEmptyDirs(dir string) {
	for dir != s.root && strings.HasPrefix(dir, s.root+string(os.PathSeparator)) {
		if err := os.Remove(dir); err != nil {
			return
		}
		dir = filepath.Dir(dir)
	}
}

// listEntry is a key or a delimiter-collapsed prefix, sortable together.
type listEntry struct {
	name     string
	isPrefix bool
	info     ObjectInfo
}

func (s *fsStore) List(ctx context.Context, prefix string, opts ListOptions) (ListResult, error) {
	if err := ctx.Err(); err != nil {
		return ListResult{}, err
	}
	if err := validatePrefix(prefix); err != nil {
		return ListResult{}, err
	}
	if opts.Delimiter != "" && opts.Delimiter != "/" {
		return ListResult{}, fmt.Errorf("objstore: unsupported delimiter %q", opts.Delimiter)
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = defaultListLimit
	}

	// Walk only the directory the prefix lives in, not the whole root.
	startDir := s.root
	if i := strings.LastIndex(prefix, "/"); i >= 0 {
		startDir = filepath.Join(s.root, filepath.FromSlash(prefix[:i]))
	}
	if _, err := os.Stat(startDir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ListResult{}, nil
		}
		return ListResult{}, fmt.Errorf("objstore: list: %w", err)
	}

	byName := map[string]listEntry{}
	err := filepath.WalkDir(startDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			// A directory removed mid-walk by a concurrent Delete is not an error.
			if errors.Is(werr, fs.ErrNotExist) {
				return nil
			}
			return werr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), tmpPrefix) {
			return nil
		}
		rel, err := filepath.Rel(s.root, p)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		rest := key[len(prefix):]
		if opts.Delimiter != "" {
			if i := strings.Index(rest, opts.Delimiter); i >= 0 {
				cp := prefix + rest[:i+1]
				byName[cp] = listEntry{name: cp, isPrefix: true}
				return nil
			}
		}
		st, err := d.Info()
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		byName[key] = listEntry{name: key, info: ObjectInfo{Key: key, Size: st.Size(), ModTime: st.ModTime()}}
		return nil
	})
	if err != nil {
		return ListResult{}, fmt.Errorf("objstore: list: %w", err)
	}

	entries := make([]listEntry, 0, len(byName))
	for _, e := range byName {
		if opts.Token != "" && e.name <= opts.Token {
			continue
		}
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })

	var res ListResult
	if len(entries) > limit {
		entries = entries[:limit]
		res.NextToken = entries[len(entries)-1].name
	}
	for _, e := range entries {
		if e.isPrefix {
			res.Prefixes = append(res.Prefixes, e.name)
		} else {
			res.Objects = append(res.Objects, e.info)
		}
	}
	return res, nil
}

func (s *fsStore) Presign(context.Context, string, PresignOp, time.Duration) (string, error) {
	return "", ErrPresignUnsupported
}
