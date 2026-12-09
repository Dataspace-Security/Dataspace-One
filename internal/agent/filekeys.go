package agent

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/client"
	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/filecrypt"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// fileKeyStore holds the workspace's file keys (encrypt verdict). On disk
// they are sealed under the agent's own at-rest key, never in the clear.
type fileKeyStore struct {
	mu      sync.RWMutex
	keys    map[string][]byte
	current string
	path    string
	key     []byte
}

const fileKeysFile = "filekeys.bin"

func openFileKeyStore(dataDir string) (*fileKeyStore, error) {
	k, err := config.SpoolKey(dataDir)
	if err != nil {
		return nil, err
	}
	st := &fileKeyStore{keys: map[string][]byte{}, path: filepath.Join(dataDir, fileKeysFile), key: k}
	if b, err := os.ReadFile(st.path); err == nil {
		var fk protocol.FileKeys
		if plain, err := st.open(b); err == nil && json.Unmarshal(plain, &fk) == nil {
			st.setLocked(fk)
		}
	}
	return st, nil
}

func (s *fileKeyStore) aead() (cipher.AEAD, error) {
	b, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (s *fileKeyStore) open(b []byte) ([]byte, error) {
	a, err := s.aead()
	if err != nil {
		return nil, err
	}
	if len(b) < a.NonceSize() {
		return nil, errors.New("file keys: damaged")
	}
	return a.Open(nil, b[:a.NonceSize()], b[a.NonceSize():], []byte(fileKeysFile))
}

func (s *fileKeyStore) setLocked(fk protocol.FileKeys) {
	m := map[string][]byte{}
	for _, k := range fk.Keys {
		if len(k.Key) == 32 {
			m[k.ID] = k.Key
		}
	}
	if _, ok := m[fk.Current]; ok {
		s.keys, s.current = m, fk.Current
	}
}

// set replaces the keys and saves them sealed.
func (s *fileKeyStore) set(fk protocol.FileKeys) error {
	plain, err := json.Marshal(fk)
	if err != nil {
		return err
	}
	a, err := s.aead()
	if err != nil {
		return err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := a.Seal(nonce, nonce, plain, []byte(fileKeysFile))
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setLocked(fk)
	return nil
}

// FileKey implements filecrypt.Keyring.
func (s *fileKeyStore) FileKey(id string) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.keys[id]
	return k, ok
}

// Current is the key new files are encrypted with.
func (s *fileKeyStore) Current() (filecrypt.Key, bool) {
	if s == nil {
		return filecrypt.Key{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.keys[s.current]
	return filecrypt.Key{ID: s.current, Key: k}, ok
}

// fileKeysLoop keeps the keys current: at start, then every six hours (an
// hour after a failure).
func (a *Agent) fileKeysLoop(ctx context.Context) {
	if a.fileKeys == nil {
		return
	}
	for {
		wait := 6 * time.Hour
		fk, err := a.api().FileKeys(ctx)
		switch {
		case errors.Is(err, client.ErrUnauthorized):
			if !a.waitAfterRejection(ctx) {
				return
			}
			continue
		case err != nil:
			wait = time.Hour
			a.log.Debug("file keys fetch failed", "err", err)
		default:
			if err := a.fileKeys.set(fk); err != nil {
				a.log.Warn("could not keep the file keys", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func openFileKeysOrNil(dataDir string, log interface{ Warn(string, ...any) }) *fileKeyStore {
	if dataDir == "" {
		return nil
	}
	st, err := openFileKeyStore(dataDir)
	if err != nil {
		log.Warn("file keys unavailable; encrypt verdicts will block without encrypting", "err", err)
		return nil
	}
	return st
}
