package installtag

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// DebCodePath is where a stamped .deb installs the enrolment code. The
// package's install step reads it, enrols, and empties it.
const DebCodePath = "/usr/share/dssone-agent/enrolment-code"

// ErrNotDeb: not a .deb this can stamp (not an ar archive, or its contents
// are not gzip-compressed).
var ErrNotDeb = errors.New("installtag: not a gzip-compressed .deb")

// StampDeb returns a copy of a .deb whose contents also install the
// enrolment code at DebCodePath (root only), so a person who double-clicks
// the package in a software centre enrols with nothing to type, however the
// file was renamed or passed on. A .deb is not signed by dpkg at install, so
// rewriting its data member is sound; an .rpm or a macOS package is signed
// over its contents and is not stamped.
func StampDeb(deb []byte, code string) ([]byte, error) {
	if !Valid(code) {
		return nil, ErrBadTag
	}
	const magic = "!<arch>\n"
	if !bytes.HasPrefix(deb, []byte(magic)) {
		return nil, ErrNotDeb
	}
	var out bytes.Buffer
	out.WriteString(magic)
	off := len(magic)
	stamped := false
	for off+60 <= len(deb) {
		h := deb[off : off+60]
		name := strings.TrimRight(strings.TrimSpace(string(h[:16])), "/")
		size, err := strconv.Atoi(strings.TrimSpace(string(h[48:58])))
		if err != nil || off+60+size > len(deb) {
			return nil, ErrNotDeb
		}
		body := deb[off+60 : off+60+size]
		if name == "data.tar.gz" {
			nb, err := addCodeToTarGz(body, code)
			if err != nil {
				return nil, err
			}
			body = nb
			stamped = true
		}
		hdr := make([]byte, 60)
		copy(hdr, h)
		copy(hdr[48:58], fmt.Sprintf("%-10d", len(body)))
		out.Write(hdr)
		out.Write(body)
		if len(body)%2 == 1 {
			out.WriteByte('\n')
		}
		off += 60 + size
		if size%2 == 1 {
			off++
		}
	}
	if !stamped {
		return nil, ErrNotDeb
	}
	return out.Bytes(), nil
}

func addCodeToTarGz(gz []byte, code string) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, ErrNotDeb
	}
	tr := tar.NewReader(zr)
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	tw := tar.NewWriter(zw)
	target := "." + DebCodePath
	var mtime time.Time
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("installtag: .deb contents: %w", err)
		}
		if h.Name == target || h.Name == strings.TrimPrefix(target, ".") {
			continue // a re-stamp replaces the code
		}
		if mtime.IsZero() {
			mtime = h.ModTime
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := io.Copy(tw, tr); err != nil { // #nosec G110 -- our own package from the distribution folder
			return nil, err
		}
	}
	body := []byte(code + "\n")
	if err := tw.WriteHeader(&tar.Header{
		Name: target, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg,
		Uname: "root", Gname: "root", ModTime: mtime, Format: tar.FormatGNU,
	}); err != nil {
		return nil, err
	}
	if _, err := tw.Write(body); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
