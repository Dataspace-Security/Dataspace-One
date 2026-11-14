package detection

import (
	"github.com/dataspace-security/dssone/internal/extract"

	"archive/zip"
	"strings"
)

// macroDetector finds Office Open XML (OOXML) documents that carry a VBA
// macro project. .docm, .xlsm, .pptm, and their template/add-in variants are
// all zip containers, and a macro-enabled one carries a fixed, well-known
// part name per ECMA-376: word/vbaProject.bin, xl/vbaProject.bin, or
// ppt/vbaProject.bin.
//
// This is a narrow first slice of the "Content Disarm & Reconstruction" gap
// in docs/features/04-policy-enforcement.md: detection only, not stripping.
// A policy can already act on the result today --
// {"data": {"detector": "macros_present"}} -- the CDR entry itself still
// needs the sanitiser this does not attempt.
//
// It is the first Detector in this package that is not a *pattern: it looks
// at container structure, not a text span, so Find returns a single
// zero-length match at offset 0 when it finds one -- the convention this
// package uses for "the whole document matched, not a span within it."
// scoreContext and resolveOverlaps (engine.go) both degrade harmlessly
// against a 0,0 span: the "context window" and "line around" they compute
// from it are a prefix of the raw file bytes, and negativeContext's word
// list has no realistic chance of matching by coincidence in compressed
// binary data. Any future structural detector should keep this convention
// rather than inventing another one.
type macroDetector struct{}

func (macroDetector) ID() string { return "macros_present" }

// readsContainer marks the macro check as reading the file's structure, so
// Scan hands it Options.Container when the text it was given is extracted.
func (macroDetector) readsContainer() {}

// macroProjectParts is fixed by ECMA-376, not exhaustive by design choice:
// these are the only part names a macro-enabled OOXML document uses for its
// VBA project. A first slice checks the part name directly; reading
// [Content_Types].xml to confirm the declared content type is the natural
// next step if a document ever renames the part to evade this, not needed
// to catch the ordinary case.
var macroProjectParts = map[string]bool{
	"word/vbaProject.bin": true,
	"xl/vbaProject.bin":   true,
	"ppt/vbaProject.bin":  true,
}

// MacroPartNames returns the fixed part names above, exported so a
// sanitiser (internal/cdr, the other half of the CDR gap this detector's own
// comment names) strips exactly the parts this package finds -- not a
// second, hand-maintained copy of the same three names to drift out of sync
// with this one. Returns a copy: the caller gets its own map to hold, not a
// handle onto this package's internal state.
func MacroPartNames() map[string]bool {
	out := make(map[string]bool, len(macroProjectParts))
	for k, v := range macroProjectParts {
		out[k] = v
	}
	return out
}

// Find treats text as raw file bytes, not readable prose -- consistent with
// how the agent's decision loop already reads a file today (no extraction
// step exists yet for any format; see cmd/dssonectl's own comment on that) and
// with how a Go string is just a byte sequence regardless of what Scan's own
// documentation calls it.
//
// Fails closed, silently, on anything that is not a well-formed zip: a
// truncated file (Options.MaxBytes truncates from the end, and a zip's
// central directory lives there, so a macro-enabled document past the size
// cap is invisible to this detector -- a stated limitation, see
// docs/DETECTION.md, not a silent one) or, overwhelmingly the common case,
// a file that is simply not an OOXML document at all.
func (macroDetector) Find(text string) []Match {
	r, err := zip.NewReader(strings.NewReader(text), int64(len(text)))
	if err != nil {
		return nil
	}
	for _, f := range r.File {
		if macroProjectParts[f.Name] {
			return []Match{{Detector: "macros_present", Confidence: ConfStructural}}
		}
	}
	return nil
}

// containerReader is a detector that inspects the file as a container rather
// than its words; see Options.Container.
type containerReader interface{ readsContainer() }

// encryptedDetector reports a password-protected ZIP, Office file or PDF as
// one whole-file match, by the same offset-0 convention as the macro check.
// Encrypting before exfiltrating is the oldest way around content
// inspection: the content cannot be read, but that it was locked can, and a
// policy can act on it ("block encrypted files to personal cloud").
type encryptedDetector struct{}

func (encryptedDetector) ID() string      { return "encrypted_file" }
func (encryptedDetector) readsContainer() {}

func (encryptedDetector) Find(text string) []Match {
	if extract.IsEncrypted([]byte(text)) {
		return []Match{{Detector: "encrypted_file", Confidence: ConfStructural}}
	}
	return nil
}
