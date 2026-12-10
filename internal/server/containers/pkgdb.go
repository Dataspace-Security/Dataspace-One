// Package containers is the container half of PRD 7.17 and 14: registry
// connections, an image inventory with digests and tags, the packages inside
// each image read from its layers' package databases, vulnerability findings
// matched against the workspace's imported catalogue, CycloneDX SBOMs out and
// CycloneDX/SPDX SBOMs in, cosign signature checks, base-image advice, a
// promotion policy answered as a Kubernetes admission webhook, and
// remediation tracking.
//
// What it never does: run an image, exec into a container, or change a
// running container. A finding on a running image is fixed by rebuilding
// the image and rolling it out; this package records that a rebuild is
// needed and notices when a new digest without the finding is running.
package containers

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	_ "modernc.org/sqlite" // the rpm sqlite database; pure Go, no cgo
)

// Ecosystems a package can come from.
const (
	EcoDeb = "deb"
	EcoAPK = "apk"
	EcoRPM = "rpm"
	// EcoOther is a component read from an uploaded SBOM whose purl type is
	// none of the three (npm, pypi, maven, ...).
	EcoOther = "other"
)

// Package is one installed package as its package manager recorded it.
// Version is the manager's own string (epoch:version-release for rpm), the
// same exact string a catalogue record must name to match.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Arch      string `json:"arch,omitempty"`
	// Source is the source package (dpkg Source, apk origin), when recorded.
	Source string `json:"source,omitempty"`
	// PURL is set for packages read from an uploaded SBOM.
	PURL string `json:"purl,omitempty"`
}

// MaxPackages bounds one image's package list.
const MaxPackages = 20000

// ParseDpkgStatus reads /var/lib/dpkg/status (many paragraphs) or one
// distroless /var/lib/dpkg/status.d/<name> file. A paragraph with a Status
// field counts only when that status ends in "installed"; status.d files
// carry no Status and count.
func ParseDpkgStatus(data []byte) []Package {
	var out []Package
	for _, para := range splitParagraphs(data) {
		f := fields(para)
		name, ver := f["Package"], f["Version"]
		if name == "" || ver == "" {
			continue
		}
		if st, ok := f["Status"]; ok && !strings.HasSuffix(strings.TrimSpace(st), " installed") {
			continue
		}
		src := f["Source"]
		if i := strings.IndexByte(src, ' '); i > 0 {
			src = src[:i]
		}
		out = append(out, Package{Ecosystem: EcoDeb, Name: name, Version: ver, Arch: f["Architecture"], Source: src})
	}
	return out
}

// ParseAPKInstalled reads Alpine's /lib/apk/db/installed: one package per
// blank-line-separated block, one letter and a colon per line.
func ParseAPKInstalled(data []byte) []Package {
	var out []Package
	for _, para := range splitParagraphs(data) {
		var p Package
		p.Ecosystem = EcoAPK
		for _, line := range strings.Split(para, "\n") {
			if len(line) < 2 || line[1] != ':' {
				continue
			}
			v := strings.TrimSpace(line[2:])
			switch line[0] {
			case 'P':
				p.Name = v
			case 'V':
				p.Version = v
			case 'A':
				p.Arch = v
			case 'o':
				p.Source = v
			}
		}
		if p.Name != "" && p.Version != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitParagraphs(data []byte) []string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	var out []string
	for _, p := range strings.Split(text, "\n\n") {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

// fields reads RFC 822-style "Key: value" lines; continuation lines (leading
// space) are skipped, since nothing here needs a multi-line value.
func fields(para string) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(para))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if i := strings.IndexByte(line, ':'); i > 0 {
			out[line[:i]] = strings.TrimSpace(line[i+1:])
		}
	}
	return out
}

// rpm header tags and types (rpm's lib/rpmtag.h).
const (
	rpmTagName    = 1000
	rpmTagVersion = 1001
	rpmTagRelease = 1002
	rpmTagEpoch   = 1003
	rpmTagArch    = 1022
	rpmTagSource  = 1044 // SOURCERPM

	rpmTypeInt32  = 4
	rpmTypeString = 6
	rpmTypeI18N   = 9
)

// ParseRPMHeader reads one header blob as rpmdb stores it: index count and
// data length (big-endian int32 each), the index entries (tag, type, offset,
// count), then the data. Every offset is bounds-checked: the blob comes from
// an image somebody else built.
func ParseRPMHeader(blob []byte) (Package, error) {
	if len(blob) < 8 {
		return Package{}, errors.New("rpm header: short")
	}
	il := int(binary.BigEndian.Uint32(blob[0:4]))
	dl := int(binary.BigEndian.Uint32(blob[4:8]))
	if il <= 0 || il > 100000 || dl < 0 || dl > 64<<20 || 8+il*16+dl > len(blob) {
		return Package{}, errors.New("rpm header: bad sizes")
	}
	data := blob[8+il*16 : 8+il*16+dl]
	str := func(off int) string {
		if off < 0 || off >= len(data) {
			return ""
		}
		end := bytes.IndexByte(data[off:], 0)
		if end < 0 {
			return ""
		}
		return string(data[off : off+end])
	}
	var p Package
	p.Ecosystem = EcoRPM
	epoch := -1
	var version, release string
	for i := 0; i < il; i++ {
		e := blob[8+i*16 : 8+i*16+16]
		tag := int32(binary.BigEndian.Uint32(e[0:4]))
		typ := binary.BigEndian.Uint32(e[4:8])
		off := int(int32(binary.BigEndian.Uint32(e[8:12])))
		switch {
		case typ == rpmTypeString || typ == rpmTypeI18N:
			v := str(off)
			switch tag {
			case rpmTagName:
				p.Name = v
			case rpmTagVersion:
				version = v
			case rpmTagRelease:
				release = v
			case rpmTagArch:
				p.Arch = v
			case rpmTagSource:
				p.Source = v
			}
		case typ == rpmTypeInt32 && tag == rpmTagEpoch:
			if off >= 0 && off+4 <= len(data) {
				epoch = int(int32(binary.BigEndian.Uint32(data[off : off+4])))
			}
		}
	}
	if p.Name == "" || version == "" {
		return Package{}, errors.New("rpm header: no name or version")
	}
	p.Version = version
	if release != "" {
		p.Version += "-" + release
	}
	if epoch > 0 {
		p.Version = fmt.Sprintf("%d:%s", epoch, p.Version)
	}
	return p, nil
}

// ParseRPMSqlite reads rpm's sqlite database (rpmdb.sqlite, RHEL 9, Fedora
// 33+, Amazon Linux 2023): table Packages, one header blob per row. The
// Berkeley DB (RHEL 7/8 "Packages") and NDB formats are not read; Inventory
// notes them instead.
func ParseRPMSqlite(data []byte) ([]Package, error) {
	dir, err := os.MkdirTemp("", "dssone-rpmdb-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "rpmdb.sqlite")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rows, err := db.Query(`select blob from Packages`)
	if err != nil {
		return nil, fmt.Errorf("rpm sqlite: %w", err)
	}
	defer rows.Close()
	var out []Package
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return nil, err
		}
		if p, err := ParseRPMHeader(blob); err == nil {
			// gpg-pubkey entries are keys, not software.
			if p.Name != "gpg-pubkey" {
				out = append(out, p)
			}
		}
		if len(out) >= MaxPackages {
			break
		}
	}
	return out, rows.Err()
}

// SortPackages orders packages by ecosystem, name and version and drops exact
// duplicates, so a stored list and a generated SBOM are stable.
func SortPackages(in []Package) []Package {
	sort.Slice(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	out := make([]Package, 0, len(in))
	for _, p := range in {
		if n := len(out); n > 0 && p.Ecosystem == out[n-1].Ecosystem && p.Name == out[n-1].Name && p.Version == out[n-1].Version {
			continue
		}
		out = append(out, p)
	}
	if len(out) > MaxPackages {
		out = out[:MaxPackages]
	}
	return out
}
