package crx

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
)

// UpdateXML is the update manifest a force-install policy points Chrome and
// Edge at ("<id>;<this URL>"): the gupdate protocol 2.0 response naming one
// extension, its version and where to download it.
//
// hash_sha256 makes the browser check the download against the package this
// manifest was written for, so a CRX swapped on the server without the
// manifest being rewritten is refused rather than installed.
func UpdateXML(id, version, codebase string, crxBytes []byte) []byte {
	sum := sha256.Sum256(crxBytes)
	var b bytes.Buffer
	b.WriteString("<?xml version='1.0' encoding='UTF-8'?>\n")
	b.WriteString("<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n")
	b.WriteString("  <app appid='" + attr(id) + "'>\n")
	b.WriteString("    <updatecheck codebase='" + attr(codebase) + "' version='" + attr(version) +
		"' hash_sha256='" + hex.EncodeToString(sum[:]) + "' />\n")
	b.WriteString("  </app>\n</gupdate>\n")
	return b.Bytes()
}

func attr(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	// EscapeText leaves the single quote alone; the attributes here use it.
	return string(bytes.ReplaceAll(b.Bytes(), []byte("'"), []byte("&#39;")))
}
