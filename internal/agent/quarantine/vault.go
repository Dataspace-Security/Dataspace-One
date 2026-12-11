// Package quarantine is the endpoint's quarantine vault: a file a quarantine
// verdict stops is moved here, encrypted, out of the user's reach, and a note
// is left where it was. An administrator later releases it (back to where it
// was) or deletes it, by a grant the agent verifies under its pinned key.
package quarantine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/privdir"
	"github.com/dataspace-security/dssone/internal/agent/usernote"
)

// MaxFileBytes bounds what is moved into the vault. A larger file is still
// blocked; the event says it was too large to quarantine.
const MaxFileBytes = 64 << 20

// NoteSuffix is appended to the original name for the note left behind.
const NoteSuffix = ".quarantined.txt"

var idRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ErrTooLarge is a file over MaxFileBytes.
var ErrTooLarge = errors.New("quarantine: the file is too large to quarantine (it was still blocked)")

// Entry is one vault item's record, stored beside it.
type Entry struct {
	ID            string    `json:"id"`
	OriginalPath  string    `json:"original_path"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	Mode          uint32    `json:"mode"`
	QuarantinedAt time.Time `json:"quarantined_at"`
	PolicyID      string    `json:"policy_id,omitempty"`
	// NotePath is where the note was left, when it was (it is a sibling
	// name when OriginalPath+NoteSuffix was already taken).
	NotePath string `json:"note_path,omitempty"`
}

// Vault is a directory of encrypted files and their records.
type Vault struct {
	dir string
	key []byte // 32 bytes, AES-256-GCM
	now func() time.Time
}

// Open opens (creating) the vault at dir with key.
func Open(dir string, key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, errors.New("quarantine: the vault key must be 32 bytes")
	}
	if err := privdir.Ensure(dir); err != nil {
		return nil, err
	}
	return &Vault{dir: dir, key: key, now: time.Now}, nil
}

func (v *Vault) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (v *Vault) paths(id string) (blob, meta string) {
	return filepath.Join(v.dir, id+".bin"), filepath.Join(v.dir, id+".json")
}

// Quarantine moves path into the vault: encrypts it there, removes the
// original, and leaves a note in its place. The original is removed only
// once the encrypted copy and its record are safely written.
func (v *Vault) Quarantine(path, policyID, note string) (Entry, error) {
	return v.QuarantineNoted(path, policyID, func(Entry) string { return note })
}

// QuarantineNoted is Quarantine with the note's text built from the entry
// (its reference and time). The note is created exclusively -- never through
// a symlink or over an existing file the user planted at its name -- and
// given to the owner of the quarantined file (see package usernote).
func (v *Vault) QuarantineNoted(path, policyID string, note func(Entry) string) (Entry, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return Entry{}, err
	}
	if !fi.Mode().IsRegular() {
		return Entry{}, errors.New("quarantine: not a regular file")
	}
	if fi.Size() > MaxFileBytes {
		return Entry{}, ErrTooLarge
	}
	plain, err := os.ReadFile(path)
	if err != nil {
		return Entry{}, err
	}
	sum := sha256.Sum256(plain)
	idb := make([]byte, 16)
	if _, err := rand.Read(idb); err != nil {
		return Entry{}, err
	}
	e := Entry{ID: hex.EncodeToString(idb), OriginalPath: path, SHA256: hex.EncodeToString(sum[:]),
		Size: int64(len(plain)), Mode: uint32(fi.Mode().Perm()), QuarantinedAt: v.now().UTC(), PolicyID: policyID}
	aead, err := v.aead()
	if err != nil {
		return Entry{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Entry{}, err
	}
	blob, meta := v.paths(e.ID)
	sealed := aead.Seal(nonce, nonce, plain, []byte(e.ID))
	if err := writeSync(blob, sealed); err != nil {
		return Entry{}, err
	}
	rec, _ := json.Marshal(e)
	if err := writeSync(meta, rec); err != nil {
		_ = os.Remove(blob)
		return Entry{}, err
	}
	if err := os.Remove(path); err != nil {
		_ = os.Remove(blob)
		_ = os.Remove(meta)
		return Entry{}, fmt.Errorf("quarantine: could not remove the original: %w", err)
	}
	if np, err := usernote.Write(path+NoteSuffix, []byte(note(e)), fi); err == nil {
		e.NotePath = np
		if rec, err := json.Marshal(e); err == nil {
			_ = os.WriteFile(meta+".tmp", rec, 0o600)
			if os.Rename(meta+".tmp", meta) != nil {
				_ = os.Remove(meta + ".tmp")
			}
		}
	}
	return e, nil
}

func writeSync(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Get reads an entry's record.
func (v *Vault) Get(id string) (Entry, error) {
	if !idRe.MatchString(id) {
		return Entry{}, errors.New("quarantine: not a vault id")
	}
	_, meta := v.paths(id)
	b, err := os.ReadFile(meta)
	if err != nil {
		return Entry{}, err
	}
	var e Entry
	err = json.Unmarshal(b, &e)
	return e, err
}

// Release puts a file back where it was, with its permissions, and removes
// the note. It refuses to overwrite a file that is there now.
func (v *Vault) Release(id string) (Entry, error) {
	e, err := v.Get(id)
	if err != nil {
		return Entry{}, err
	}
	blob, meta := v.paths(id)
	sealed, err := os.ReadFile(blob)
	if err != nil {
		return Entry{}, err
	}
	aead, err := v.aead()
	if err != nil {
		return Entry{}, err
	}
	if len(sealed) < aead.NonceSize() {
		return Entry{}, errors.New("quarantine: the vault entry is damaged")
	}
	plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(id))
	if err != nil {
		return Entry{}, errors.New("quarantine: the vault entry does not decrypt")
	}
	if sum := sha256.Sum256(plain); hex.EncodeToString(sum[:]) != e.SHA256 {
		return Entry{}, errors.New("quarantine: the vault entry does not match its record")
	}
	f, err := os.OpenFile(e.OriginalPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(e.Mode)|0o200)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return Entry{}, errors.New("quarantine: a file now exists at the original path; it was not overwritten")
		}
		return Entry{}, err
	}
	if _, err := f.Write(plain); err != nil {
		f.Close()
		return Entry{}, err
	}
	if err := f.Close(); err != nil {
		return Entry{}, err
	}
	note := e.NotePath
	if note == "" {
		note = e.OriginalPath + NoteSuffix
	}
	if fi, err := os.Lstat(note); err == nil && fi.Mode().IsRegular() {
		_ = os.Remove(note)
	}
	_ = os.Remove(blob)
	_ = os.Remove(meta)
	return e, nil
}

// Delete destroys an entry.
func (v *Vault) Delete(id string) (Entry, error) {
	e, err := v.Get(id)
	if err != nil {
		return Entry{}, err
	}
	blob, meta := v.paths(id)
	if err := os.Remove(blob); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Entry{}, err
	}
	_ = os.Remove(meta)
	return e, nil
}

// Size is the vault's bytes on disk and entry count, for health reporting.
func (v *Vault) Size() (int64, int) {
	var total int64
	n := 0
	entries, _ := os.ReadDir(v.dir)
	for _, d := range entries {
		if info, err := d.Info(); err == nil && filepath.Ext(d.Name()) == ".bin" {
			total += info.Size()
			n++
		}
	}
	return total, n
}
