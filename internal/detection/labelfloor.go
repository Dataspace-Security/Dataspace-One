package detection

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// LabelFloorExt is the sidecar extension a user-applied classification is
// read from: <path>.dlplabel beside the file it labels.
//
// First slice of "user-applied classification"
// (docs/features/01-detection-classification.md) -- every label everywhere
// else in this package is detection-derived, and this is the one case
// detection cannot reach on its own: a document that is sensitive purely by
// context, with no regulated identifier in it for any detector, EDM index,
// or macro check to find.
//
// A sidecar file, not an extended attribute. The agent's only established
// cross-platform pattern is a build-tag file per OS behind a shared
// interface (internal/agent/collectors/*_windows.go and its siblings), never
// a syscall-level abstraction, and xattr specifically has no Windows
// equivalent at all -- NTFS Alternate Data Streams are a different mechanism
// with no unified Go library and nothing in go.mod to build on. A sidecar
// file is the same bytes, read the same way, on every platform this agent
// ships for.
const LabelFloorExt = ".dlplabel"

// labelsByName is matched case-insensitively: a person hand-editing a
// sidecar file will not reliably match a Go constant's exact casing, and
// there is no reason this should be pickier than it has to be.
//
// Deliberately just the four built-in labels. A tenant may define its own
// hierarchy for policy purposes (Label's own doc comment says so), but nothing
// carries that hierarchy down to the agent today -- found.Label always comes
// from this package, which only knows these four. Recognising a name the
// agent cannot otherwise produce would let a floor claim a rank with no
// defined meaning here, which is worse than not recognising it.
var labelsByName = map[string]Label{
	strings.ToLower(Public.Name):       Public,
	strings.ToLower(Internal.Name):     Internal,
	strings.ToLower(Confidential.Name): Confidential,
	strings.ToLower(Restricted.Name):   Restricted,
}

// LabelFloor reads path+LabelFloorExt and reports the label it names, if
// any. The caller's job, not this function's: raise its own label to the
// floor when the floor outranks it, never lower it -- LabelFloor only
// answers "what does the sidecar say", not "what should win".
//
// Unreadable, empty, or unrecognised content is not an error and is not
// logged: the sidecar is optional by nature, missing on every ordinary file,
// and a floor nobody can act on is the same as no floor. A typo in a
// hand-written sidecar fails the same quiet way a missing one does, which is
// the right default for a mechanism with no write-time validation of its
// own -- see the feature doc for what that leaves out, and ParseLabelName
// below for the one write path this package does provide.
func LabelFloor(path string) (Label, bool) {
	if path == "" {
		return Label{}, false
	}
	f, err := os.Open(path + LabelFloorExt)
	if err != nil {
		return Label{}, false
	}
	defer f.Close()

	// A label name, not a document. Restricted is the longest built-in name
	// at 10 bytes; 128 is generous headroom for a custom tenant label
	// without reading an arbitrarily large file just to throw it away --
	// there is no reason a sidecar file should cost more than a stat plus a
	// few bytes to check.
	buf := make([]byte, 128)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return Label{}, false
	}
	return ParseLabelName(string(buf[:n]))
}

// ParseLabelName matches name, trimmed and case-insensitively, against the
// four built-in labels -- the same lookup LabelFloor applies to a sidecar
// file's contents, exported so a writer (dsctl's "label set" command is the
// first one) validates against the exact set a reader will later recognise,
// rather than keeping its own copy of the same four names to drift out of
// sync with this one.
func ParseLabelName(name string) (Label, bool) {
	label, ok := labelsByName[strings.ToLower(strings.TrimSpace(name))]
	return label, ok
}

// SetLabelFloor writes path+LabelFloorExt so it reads back as label -- the
// one write path for a floor, shared by dsctl label set (run from a
// terminal on the endpoint) and the "label" operator command
// (internal/protocol.CommandKindLabel, dispatched from the console). Reads
// its own write back through LabelFloor before returning success: a sidecar
// this function cannot read back as the label it just wrote is not one any
// agent will honour either.
func SetLabelFloor(path string, label Label) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	sidecar := path + LabelFloorExt
	if err := os.WriteFile(sidecar, []byte(label.Name+"\n"), 0o644); err != nil {
		return err
	}
	if got, ok := LabelFloor(path); !ok || got != label {
		return fmt.Errorf("detection: wrote %s but it did not read back as %s", sidecar, label.Name)
	}
	return nil
}

// ClearLabelFloor removes path+LabelFloorExt. A sidecar that does not exist
// is not an error -- "no floor" is the state this leaves either way, the
// same as a cleared one.
func ClearLabelFloor(path string) error {
	if err := os.Remove(path + LabelFloorExt); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
