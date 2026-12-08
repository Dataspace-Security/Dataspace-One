package extract

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// DLP-7: the agent skips formats with no extractable text by extension, so
// renaming customers.csv to customers.jpg used to hide it. Disguised looks at
// the first bytes instead: a file whose name says image, media, font or
// binary but whose content is text, a document or an archive is inspected.

// disguiseHead is how much of a file Disguised reads.
const disguiseHead = 512

// Disguised reports whether the file at path, whose extension is one the
// caller would skip, actually holds text or a readable container. A file that
// cannot be read is not disguised (the caller skips it as before).
func Disguised(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, disguiseHead)
	n, _ := io.ReadFull(f, head)
	return DisguisedHead(filepath.Ext(path), head[:n])
}

// DisguisedHead is Disguised over the first bytes already read.
func DisguisedHead(ext string, head []byte) bool {
	if len(head) == 0 {
		return false
	}
	ext = strings.ToLower(ext)
	switch {
	case bytes.HasPrefix(head, zipMagic), bytes.HasPrefix(head, pdfMagic):
		return true
	case bytes.HasPrefix(head, oleMagic):
		// An MSI is an OLE file; a .doc or .xls renamed is the disguise.
		return ext != ".msi"
	}
	if _, img := ImageKind(head); img {
		return false
	}
	return looksLikeText(head)
}

// LooksLikeText reports whether the start of a file reads as text. The deep
// read past the first window (DLP-7) is for text: a disk image, a video or a
// database file read on as bytes costs I/O and finds nothing a person wrote.
func LooksLikeText(b []byte) bool {
	if len(b) > 4096 {
		b = b[:4096]
	}
	// Not UTF-8 alone: a Windows-1252 export is text too. Binary formats
	// carry control bytes throughout; text has almost none.
	return len(b) > 0 && controlBytes(b)*50 <= len(b)
}

func controlBytes(b []byte) int {
	n := 0
	for _, c := range b {
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' {
			n++
		}
	}
	return n
}

// looksLikeText: valid UTF-8 (allowing a character cut at the end) with
// almost no control bytes other than whitespace.
func looksLikeText(b []byte) bool {
	for i := 0; i < utf8.UTFMax && len(b) > 0 && !utf8.Valid(b); i++ {
		b = b[:len(b)-1]
	}
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	return controlBytes(b)*50 <= len(b) // at most 2%
}
