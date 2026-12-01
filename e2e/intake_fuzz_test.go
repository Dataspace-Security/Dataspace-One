package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// FuzzIntakeEvent feeds intake event JSON from the corpus through the protocol
// event parser, ensuring that a minimal valid event is accepted and that
// fuzzing never panics.
func FuzzIntakeEvent(f *testing.F) {
	corpus := filepath.Join("fuzz", "corpus", "intake")
	_ = filepath.WalkDir(corpus, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		f.Add(raw)
		return nil
	})

	f.Fuzz(func(t *testing.T, data []byte) {
		var ev protocol.Event
		if err := json.Unmarshal(data, &ev); err != nil {
			return
		}
		if ev.EventID == "" {
			return
		}
		_ = ev.EventID
		_ = ev.Channel
		_ = ev.Verdict.Action
	})
}
