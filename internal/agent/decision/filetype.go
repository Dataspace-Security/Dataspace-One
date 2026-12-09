package decision

import (
	"io"
	"os"
	"path/filepath"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/extract"
)

// fileTypeHead is how much of a skipped file is read to name its type. An
// Office file is told from a plain ZIP by member names in its local headers,
// which sit in the first few kilobytes.
const fileTypeHead = 64 << 10

// withFileType records on obs what head shows the file to be, and whether its
// name claims something else (PRD 37). Disguised stays nil when the bytes
// show no known type: an unknown type cannot be said to disagree with the
// name. An extension that makes no claim (".dat", none at all) is not a
// disguise, so it is false rather than nil.
func withFileType(obs collector.Observation, head []byte) collector.Observation {
	t := extract.TrueType(head)
	obs.Object.TrueType = t
	obs.Object.Disguised = nil
	if t == "" {
		return obs
	}
	name := obs.Object.Path
	disguised := extract.ExtensionMismatch(filepath.Ext(name), t)
	obs.Object.Disguised = &disguised
	return obs
}

// readHead reads the start of a file for its type.
func readHead(path string) ([]byte, bool) {
	f, err := os.Open(path) // #nosec G304 -- the observed file, by design
	if err != nil {
		return nil, false
	}
	defer f.Close()
	buf := make([]byte, fileTypeHead)
	n, err := io.ReadFull(f, buf)
	if n == 0 && err != nil {
		return nil, false
	}
	return buf[:n], true
}
