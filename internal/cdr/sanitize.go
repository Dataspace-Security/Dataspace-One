// Package cdr implements Content Disarm & Reconstruction: given an Office
// Open XML (OOXML) document, it returns a copy with any VBA macro project
// stripped out.
//
// This is the other half of the CDR gap named in
// docs/features/04-policy-enforcement.md: macros_present
// (internal/detection/macro.go) finds the same three fixed part names this
// package removes, but finding was never the same as disarming -- a policy
// could already key on the detector with zero engine changes, and nothing
// existed to act on that verdict beyond allow or block.
//
// Scoped as narrowly as the detector it complements. Only the three fixed
// vbaProject.bin part names ECMA-376 defines are removed, along with every
// relationship and content-type declaration that references one of them --
// a macro project's own dependent parts (an ActiveX control, a UserForm's
// binary resources, word/vbaData.xml) are not traced and removed, the same
// "fixed part names, not exhaustive" scope macro.go's own comment already
// states for detection. What this closes: the one part any VBA project must
// have to run at all is gone, so Office has nothing left to offer to run
// when it opens the sanitised copy.
package cdr

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
)

// Sanitize reads an OOXML zip container and returns a copy with every VBA
// macro project part removed, along with the relationship and content-type
// declarations that reference it. stripped reports whether anything was
// actually removed, so a caller can tell a document that needed no work
// from one that got some -- a policy acting on this later needs that
// distinction to log or report correctly.
//
// A document with no macro project is returned unchanged (the same slice,
// not a re-zipped copy): sanitising is only ever a transformation on a
// document that actually carries a macro project.
//
// Fails closed on anything that is not a well-formed zip, or whose
// relationship or content-type parts this package cannot parse: an error,
// never a same-bytes fallback dressed up as success. A caller asking this
// package to disarm a document and silently receiving back bytes nobody
// actually inspected is the one outcome this package must never produce.
func Sanitize(input []byte) (output []byte, stripped bool, err error) {
	r, err := zip.NewReader(bytes.NewReader(input), int64(len(input)))
	if err != nil {
		return nil, false, fmt.Errorf("cdr: not a well-formed zip: %w", err)
	}

	allMacroParts := detection.MacroPartNames()
	remove := make(map[string]bool, len(allMacroParts))
	for _, f := range r.File {
		if allMacroParts[f.Name] {
			remove[f.Name] = true
		}
	}
	if len(remove) == 0 {
		return input, false, nil
	}

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, f := range r.File {
		if remove[f.Name] {
			continue
		}
		raw, err := readZipFile(f)
		if err != nil {
			return nil, false, fmt.Errorf("cdr: read %s: %w", f.Name, err)
		}

		switch {
		case f.Name == "[Content_Types].xml":
			raw, err = stripContentTypeOverrides(raw, remove)
		case strings.HasSuffix(f.Name, ".rels"):
			raw, err = stripRelationships(f.Name, raw, remove)
		}
		if err != nil {
			return nil, false, fmt.Errorf("cdr: rewrite %s: %w", f.Name, err)
		}

		fw, err := w.CreateHeader(&zip.FileHeader{Name: f.Name, Method: f.Method})
		if err != nil {
			return nil, false, fmt.Errorf("cdr: write %s: %w", f.Name, err)
		}
		if _, err := fw.Write(raw); err != nil {
			return nil, false, fmt.Errorf("cdr: write %s: %w", f.Name, err)
		}
	}
	if err := w.Close(); err != nil {
		return nil, false, fmt.Errorf("cdr: close zip: %w", err)
	}
	return buf.Bytes(), true, nil
}

// maxPartBytes bounds how much a single zip entry may decompress to. This
// package exists specifically to run against untrusted, potentially
// adversarial input -- a DLP sanitiser is exactly the tool a zip bomb
// targets -- and without this a small, highly compressed part expands
// unbounded in memory the moment readZipFile reads it. 100 MiB is generous
// against any legitimate OOXML part, embedded video and image assets
// included, and nowhere near what a bomb needs to exhaust memory on a
// process sanitising many files. A var, not a const, so a test can shrink
// it rather than needing to construct a genuinely 100 MiB payload to prove
// the cap fires.
var maxPartBytes int64 = 100 << 20

func readZipFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var buf bytes.Buffer
	n, err := buf.ReadFrom(io.LimitReader(rc, maxPartBytes+1))
	if err != nil {
		return nil, err
	}
	if n > maxPartBytes {
		return nil, fmt.Errorf("part %q exceeds %d decompressed bytes, refusing to read further (possible zip bomb)", f.Name, maxPartBytes)
	}
	return buf.Bytes(), nil
}

// relationshipsXML mirrors the OPC relationships schema
// (ECMA-376 Part 2) closely enough to filter it: an <Id, Type, Target,
// TargetMode?> tuple per <Relationship>, nothing else this package needs to
// read or preserve.
type relationshipsXML struct {
	XMLName      xml.Name          `xml:"http://schemas.openxmlformats.org/package/2006/relationships Relationships"`
	Relationship []relationshipXML `xml:"Relationship"`
}

type relationshipXML struct {
	ID         string `xml:"Id,attr"`
	Type       string `xml:"Type,attr"`
	Target     string `xml:"Target,attr"`
	TargetMode string `xml:"TargetMode,attr,omitempty"`
}

// stripRelationships drops every <Relationship> in a .rels part whose
// Target resolves to one of the parts being removed. relsPath is this
// part's own path within the package, e.g. "word/_rels/document.xml.rels";
// per OPC, a relationship's Target is relative to the directory containing
// the part the .rels file describes -- the parent of "_rels" -- not to the
// .rels file itself.
func stripRelationships(relsPath string, raw []byte, remove map[string]bool) ([]byte, error) {
	var doc relationshipsXML
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}

	baseDir := path.Dir(path.Dir(relsPath))
	kept := make([]relationshipXML, 0, len(doc.Relationship))
	for _, rel := range doc.Relationship {
		if rel.TargetMode != "External" && remove[resolveTarget(baseDir, rel.Target)] {
			continue
		}
		kept = append(kept, rel)
	}
	doc.Relationship = kept

	return marshalXML(&doc)
}

// resolveTarget applies OPC's own resolution rule: a target starting with
// "/" is package-root-relative; anything else is relative to baseDir, the
// directory of the part the owning .rels file describes.
func resolveTarget(baseDir, target string) string {
	if strings.HasPrefix(target, "/") {
		return strings.TrimPrefix(target, "/")
	}
	return path.Clean(path.Join(baseDir, target))
}

// contentTypesXML mirrors [Content_Types].xml closely enough to filter it.
// Default entries (extension -> content type) are left untouched
// deliberately: other parts legitimately share the same ".bin" extension a
// VBA project uses, and this package only ever removes an Override tied to
// one specific part it is already removing.
type contentTypesXML struct {
	XMLName  xml.Name      `xml:"http://schemas.openxmlformats.org/package/2006/content-types Types"`
	Default  []defaultXML  `xml:"Default"`
	Override []overrideXML `xml:"Override"`
}

type defaultXML struct {
	Extension   string `xml:"Extension,attr"`
	ContentType string `xml:"ContentType,attr"`
}

type overrideXML struct {
	PartName    string `xml:"PartName,attr"`
	ContentType string `xml:"ContentType,attr"`
}

func stripContentTypeOverrides(raw []byte, remove map[string]bool) ([]byte, error) {
	var doc contentTypesXML
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}

	kept := make([]overrideXML, 0, len(doc.Override))
	for _, o := range doc.Override {
		if remove[strings.TrimPrefix(o.PartName, "/")] {
			continue
		}
		kept = append(kept, o)
	}
	doc.Override = kept

	return marshalXML(&doc)
}

func marshalXML(v any) ([]byte, error) {
	out, err := xml.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), out...), nil
}
