// Package installtag carries an enrolment code inside a downloaded installer,
// so a person installs by double-clicking the file -- no command line, no
// code to type.
//
// The server writes the code into each download (Stamp) and serves it from a
// link that also names the code (/dl/<code>/<file>). On the device the code
// is looked for, in order, in the file itself (Find), in what the browser
// recorded about the download (the Windows Zone.Identifier stream, the macOS
// kMDItemWhereFroms attribute, the Linux user.xdg.origin.url attribute), and
// in the file name (CodeIn finds a code in any of those texts).
//
// Windows: an Authenticode-signed .exe keeps its signature. The tag is added
// to the end of the certificate table, which the signature does not cover,
// and the table's sizes are updated -- the technique browsers' own tagged
// installers use. An unsigned file gets the tag appended.
package installtag

import (
	"bytes"
	"encoding/binary"
	"errors"
	"regexp"
)

// codeRe matches an enrolment code (enrolcode.Prefix and base64url).
var codeRe = regexp.MustCompile(`dsone1\.[A-Za-z0-9_-]{16,1000}`)

// CodeIn returns the first enrolment code in s, or "".
func CodeIn(s []byte) string {
	return string(codeRe.Find(s))
}

// Valid reports whether code looks like an enrolment code, whole.
func Valid(code string) bool {
	m := codeRe.FindString(code)
	return m != "" && m == code
}

// marker begins a tag; the code follows, then a zero byte.
var marker = []byte("DSSONE-ENROL-TAG1:")

// maxTag bounds a tag.
const maxTag = 4096

var (
	ErrNotPE  = errors.New("installtag: not a Windows executable")
	ErrBadTag = errors.New("installtag: not an enrolment code")
)

// Stamp returns a copy of the executable with code written into it.
func Stamp(exe []byte, code string) ([]byte, error) {
	if !Valid(code) {
		return nil, ErrBadTag
	}
	tag := append(append(append([]byte{}, marker...), code...), 0)
	for len(tag)%8 != 0 { // the certificate table is 8-byte aligned
		tag = append(tag, 0)
	}
	dirOff, err := securityDir(exe)
	if err != nil {
		return nil, err
	}
	out := append([]byte{}, exe...)
	certOff := binary.LittleEndian.Uint32(exe[dirOff:])
	certSize := binary.LittleEndian.Uint32(exe[dirOff+4:])
	if certOff == 0 || certSize == 0 || int(certOff)+int(certSize) != len(exe) {
		// Unsigned, or a table that does not end the file: append.
		return append(out, tag...), nil
	}
	// Signed: grow the table (its directory size, and the last
	// WIN_CERTIFICATE's dwLength) to take in the tag. Walk the entries to
	// find the last one.
	off := int(certOff)
	last := -1
	for off+8 <= len(exe) {
		l := int(binary.LittleEndian.Uint32(exe[off:]))
		if l < 8 {
			break
		}
		last = off
		off += (l + 7) &^ 7
	}
	if last < 0 {
		return nil, errors.New("installtag: malformed certificate table")
	}
	lastLen := binary.LittleEndian.Uint32(exe[last:])
	// The last entry is padded to 8; the tag goes after that padding, and
	// the entry's length then reaches the end of the file.
	pad := ((int(lastLen) + 7) &^ 7) - int(lastLen)
	newLen := uint32(int(lastLen) + pad + len(tag))
	binary.LittleEndian.PutUint32(out[last:], newLen)
	binary.LittleEndian.PutUint32(out[dirOff+4:], certSize+uint32(len(tag)))
	return append(out, tag...), nil
}

// Find returns the code stamped into an installer, or "". Only the end of
// the file is searched; pass the last maxTag bytes or more.
func Find(tail []byte) string {
	i := bytes.LastIndex(tail, marker)
	if i < 0 {
		return ""
	}
	rest := tail[i+len(marker):]
	if j := bytes.IndexByte(rest, 0); j >= 0 {
		rest = rest[:j]
	}
	if Valid(string(rest)) {
		return string(rest)
	}
	return ""
}

// TailSize is how much of a file's end Find needs.
const TailSize = maxTag + 64

// securityDir is the file offset of the security data directory entry.
func securityDir(exe []byte) (int, error) {
	if len(exe) < 0x40 || exe[0] != 'M' || exe[1] != 'Z' {
		return 0, ErrNotPE
	}
	pe := int(binary.LittleEndian.Uint32(exe[0x3c:]))
	if pe+24 > len(exe) || !bytes.Equal(exe[pe:pe+4], []byte("PE\x00\x00")) {
		return 0, ErrNotPE
	}
	opt := pe + 24
	if opt+2 > len(exe) {
		return 0, ErrNotPE
	}
	var dirs int
	switch binary.LittleEndian.Uint16(exe[opt:]) {
	case 0x10b: // PE32
		dirs = opt + 96
	case 0x20b: // PE32+
		dirs = opt + 112
	default:
		return 0, ErrNotPE
	}
	sec := dirs + 4*8 // IMAGE_DIRECTORY_ENTRY_SECURITY
	if sec+8 > len(exe) {
		return 0, ErrNotPE
	}
	return sec, nil
}
