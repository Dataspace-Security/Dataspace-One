// Package origin reads where a file on disk came from, for the
// data.source_domains policy condition.
//
// A browser marks what it downloads, and the mark is the operating system's
// own, not ours:
//
//   - Windows writes a Zone.Identifier alternate data stream beside the file
//     -- "Mark of the Web" -- with the page it came from (ReferrerUrl) and the
//     address it was fetched from (HostUrl). Chrome, Edge and Firefox all
//     write it; Outlook and Teams do for attachments.
//   - macOS writes the com.apple.metadata:kMDItemWhereFroms extended
//     attribute, a binary property list holding the same two URLs (download
//     address first, then the page).
//   - Linux has no standard mark. Some desktops write user.xdg.origin.url
//     and most browsers do not, so SourceDomains returns nothing there and a
//     source_domains rule does not match on Linux. That is said in the
//     condition's own documentation rather than guessed around here.
//
// Only hostnames leave this package. A download URL routinely carries a
// signed token in its query string; the policy needs the host and nothing
// else, so nothing else is kept.
//
// The parsers are pure and live here, tested on every platform; reading the
// stream or the attribute lives in the OS-specific files.
package origin

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf16"
)

// maxMarkBytes bounds what is read of a mark. A real one is a few hundred
// bytes; anything near this is not one a browser wrote.
const maxMarkBytes = 64 << 10

// SourceDomains returns the hosts a file was downloaded from, most specific
// first and without duplicates, or nil when the file carries no mark this
// platform can read. Never an error: a file with an unreadable mark is a
// file with no known origin, which is what the condition treats it as.
func SourceDomains(path string) []string {
	if path == "" {
		return nil
	}
	return Domains(readMarks(path))
}

// ZoneInfo is what a Zone.Identifier stream says.
type ZoneInfo struct {
	// ZoneID is the URL security zone: 3 is the internet, 2 trusted sites,
	// 1 the intranet, 0 the local machine, 4 restricted. -1 when absent.
	ZoneID      int
	HostURL     string
	ReferrerURL string
}

// ParseZoneIdentifier reads a Zone.Identifier stream: an INI file with a
// [ZoneTransfer] section. Tolerates a UTF-8 or UTF-16LE byte-order mark
// (both are seen in the wild), CRLF or LF, and keys in any case.
func ParseZoneIdentifier(data []byte) ZoneInfo {
	info := ZoneInfo{ZoneID: -1}
	text := decodeText(data)

	inSection := false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			inSection = strings.EqualFold(line, "[ZoneTransfer]")
			continue
		}
		if !inSection {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch strings.ToLower(key) {
		case "zoneid":
			if n, err := strconv.Atoi(value); err == nil {
				info.ZoneID = n
			}
		case "hosturl":
			info.HostURL = value
		case "referrerurl":
			info.ReferrerURL = value
		}
	}
	return info
}

// decodeText turns a stream's bytes into a string, honouring a BOM.
func decodeText(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		return string(data[3:])
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		body := data[2:]
		units := make([]uint16, 0, len(body)/2)
		for i := 0; i+1 < len(body); i += 2 {
			units = append(units, binary.LittleEndian.Uint16(body[i:]))
		}
		return string(utf16.Decode(units))
	}
	return string(data)
}

// ErrNotAPlist is returned for an attribute that is not a binary plist of
// strings.
var ErrNotAPlist = errors.New("origin: not a binary property list of strings")

// ParseWhereFroms reads a kMDItemWhereFroms attribute: a binary property
// list ("bplist00") whose top object is an array of strings, or, from some
// writers, one string. Anything else in the array is skipped.
//
// Written here rather than taken from a plist library because the subset
// needed is this small -- an array and two string encodings -- and every
// offset in it comes from a file an attacker can write, so each one is
// bounds-checked by code short enough to read.
func ParseWhereFroms(data []byte) ([]string, error) {
	const headerLen, trailerLen = 8, 32
	if len(data) < headerLen+trailerLen || !bytes.HasPrefix(data, []byte("bplist00")) {
		return nil, ErrNotAPlist
	}
	trailer := data[len(data)-trailerLen:]
	offsetSize := int(trailer[6])
	refSize := int(trailer[7])
	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	tableOffset := binary.BigEndian.Uint64(trailer[24:32])

	if offsetSize < 1 || offsetSize > 8 || refSize < 1 || refSize > 8 ||
		numObjects == 0 || numObjects > 4096 || topObject >= numObjects ||
		tableOffset >= uint64(len(data)) ||
		tableOffset+numObjects*uint64(offsetSize) > uint64(len(data)-trailerLen) {
		return nil, ErrNotAPlist
	}

	objectAt := func(ref uint64) (int, bool) {
		if ref >= numObjects {
			return 0, false
		}
		start := tableOffset + ref*uint64(offsetSize)
		off := readUint(data[start : start+uint64(offsetSize)])
		if off < headerLen || off >= tableOffset {
			return 0, false
		}
		return int(off), true
	}

	top, ok := objectAt(topObject)
	if !ok {
		return nil, ErrNotAPlist
	}
	limit := int(tableOffset)

	if s, ok := parseString(data[:limit], top); ok {
		return []string{s}, nil
	}

	marker := data[top]
	if marker>>4 != 0xA {
		return nil, ErrNotAPlist
	}
	count, pos, ok := parseLength(data[:limit], top)
	if !ok || count > int(numObjects) || pos+count*refSize > limit {
		return nil, ErrNotAPlist
	}
	var out []string
	for i := 0; i < count; i++ {
		ref := readUint(data[pos+i*refSize : pos+(i+1)*refSize])
		at, ok := objectAt(ref)
		if !ok {
			continue
		}
		if s, ok := parseString(data[:limit], at); ok {
			out = append(out, s)
		}
	}
	return out, nil
}

// parseLength reads the count in an object's marker nibble, or the integer
// object that follows when the nibble is 0xF. Returns the count and where
// the object's payload starts.
func parseLength(data []byte, at int) (count, payload int, ok bool) {
	n := int(data[at] & 0x0F)
	if n != 0x0F {
		return n, at + 1, true
	}
	if at+1 >= len(data) || data[at+1]>>4 != 0x1 {
		return 0, 0, false
	}
	size := 1 << (data[at+1] & 0x0F)
	if size > 8 || at+2+size > len(data) {
		return 0, 0, false
	}
	v := readUint(data[at+2 : at+2+size])
	if v > maxMarkBytes {
		return 0, 0, false
	}
	return int(v), at + 2 + size, true
}

// parseString reads an ASCII (0x5n) or UTF-16BE (0x6n) string object.
func parseString(data []byte, at int) (string, bool) {
	if at >= len(data) {
		return "", false
	}
	switch data[at] >> 4 {
	case 0x5:
		n, pos, ok := parseLength(data, at)
		if !ok || pos+n > len(data) {
			return "", false
		}
		return string(data[pos : pos+n]), true
	case 0x6:
		n, pos, ok := parseLength(data, at)
		if !ok || pos+2*n > len(data) {
			return "", false
		}
		units := make([]uint16, n)
		for i := range units {
			units[i] = binary.BigEndian.Uint16(data[pos+2*i:])
		}
		return string(utf16.Decode(units)), true
	}
	return "", false
}

func readUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

// Domains turns recorded URLs into the hosts a policy matches on: lowercase,
// without a port, only for http and https, in order and without duplicates.
// "about:internet" (what Windows writes when it knows only the zone), blob:
// and data: URLs, and anything unparseable say nothing about a host and are
// dropped.
func Domains(urls []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, raw := range urls {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		out = append(out, host)
	}
	return out
}
