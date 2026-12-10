package containers

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// The files a layer is read for. Nothing else in a layer is kept: the tar is
// streamed past, and only these paths' bytes are held, each under its limit.
var wantedFiles = map[string]int64{
	"etc/os-release":                    64 << 10,
	"usr/lib/os-release":                64 << 10,
	"var/lib/dpkg/status":               32 << 20,
	"lib/apk/db/installed":              32 << 20,
	"var/lib/rpm/rpmdb.sqlite":          256 << 20,
	"usr/lib/sysimage/rpm/rpmdb.sqlite": 256 << 20,
	"var/lib/rpm/Packages":              0, // Berkeley DB: noted, not read
	"usr/lib/sysimage/rpm/Packages.db":  0, // NDB: noted, not read
	"var/lib/rpm/Packages.db":           0,
}

const dpkgStatusDir = "var/lib/dpkg/status.d/"

func wanted(name string) (int64, bool) {
	if lim, ok := wantedFiles[name]; ok {
		return lim, true
	}
	if strings.HasPrefix(name, dpkgStatusDir) && !strings.Contains(name[len(dpkgStatusDir):], "/") &&
		!strings.HasSuffix(name, ".md5sums") {
		return 1 << 20, true
	}
	return 0, false
}

// Filesystem is the merged view of the wanted files across an image's
// layers, lowest first, with whiteouts applied: a later layer's file
// replaces an earlier one's, ".wh.<name>" deletes <name>, and an opaque
// marker ".wh..wh..opq" empties its directory of earlier layers' files.
type Filesystem struct {
	Files map[string][]byte
	// Present records a wanted path seen with a zero read limit (the rpm
	// formats this package does not parse), so Inventory can say so.
	Present map[string]bool
}

// NewFilesystem is an empty merged view.
func NewFilesystem() *Filesystem {
	return &Filesystem{Files: map[string][]byte{}, Present: map[string]bool{}}
}

// maxLayerEntries bounds the tar entries read from one layer.
const maxLayerEntries = 2_000_000

// ApplyLayer reads one layer (gzip-compressed or plain tar) and merges the
// wanted files into fs. zstd layers are refused with an error the caller
// records; the image is then reported as not fully read.
func (fs *Filesystem) ApplyLayer(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(4)
	var src io.Reader = br
	switch {
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("layer: %w", err)
		}
		defer gz.Close()
		src = gz
	case len(head) == 4 && bytes.Equal(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return errors.New("layer: zstd-compressed layers are not read")
	}
	tr := tar.NewReader(src)
	thisLayer := map[string][]byte{}
	thisPresent := map[string]bool{}
	var deleted, opaque []string
	for n := 0; ; n++ {
		if n > maxLayerEntries {
			return errors.New("layer: too many entries")
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("layer: %w", err)
		}
		name := cleanPath(h.Name)
		if name == "" {
			continue
		}
		dir, base := path.Split(name)
		if base == ".wh..wh..opq" {
			opaque = append(opaque, dir)
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			deleted = append(deleted, dir+strings.TrimPrefix(base, ".wh."))
			continue
		}
		lim, ok := wanted(name)
		if !ok || (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA) {
			continue
		}
		if lim == 0 {
			thisPresent[name] = true
			continue
		}
		if h.Size > lim {
			return fmt.Errorf("layer: %s is larger than %d bytes", name, lim)
		}
		b, err := io.ReadAll(io.LimitReader(tr, lim+1))
		if err != nil {
			return fmt.Errorf("layer: %w", err)
		}
		thisLayer[name] = b
	}
	// Whiteouts in this layer act on the layers below it, then this layer's
	// own files land on top.
	for _, d := range opaque {
		for k := range fs.Files {
			if strings.HasPrefix(k, d) {
				delete(fs.Files, k)
			}
		}
		for k := range fs.Present {
			if strings.HasPrefix(k, d) {
				delete(fs.Present, k)
			}
		}
	}
	for _, d := range deleted {
		for k := range fs.Files {
			if k == d || strings.HasPrefix(k, d+"/") {
				delete(fs.Files, k)
			}
		}
		for k := range fs.Present {
			if k == d || strings.HasPrefix(k, d+"/") {
				delete(fs.Present, k)
			}
		}
	}
	for k, v := range thisLayer {
		fs.Files[k] = v
	}
	for k := range thisPresent {
		fs.Present[k] = true
	}
	return nil
}

func cleanPath(p string) string {
	p = path.Clean("/" + strings.TrimPrefix(p, "./"))
	return strings.TrimPrefix(p, "/")
}

// OSRelease is the distribution an image says it is.
type OSRelease struct {
	ID        string `json:"id,omitempty"`
	VersionID string `json:"version_id,omitempty"`
	Pretty    string `json:"pretty_name,omitempty"`
}

// Inventory is what an image's package databases name.
type Inventory struct {
	OS       OSRelease `json:"os"`
	Packages []Package `json:"packages"`
	// Notes say what could not be read (a Berkeley DB rpm database, a zstd
	// layer). An image with notes and no packages is "not read", not "clean".
	Notes []string `json:"notes,omitempty"`
}

// Inventory reads the merged files.
func (fs *Filesystem) Inventory() Inventory {
	var inv Inventory
	rel := fs.Files["etc/os-release"]
	if rel == nil {
		rel = fs.Files["usr/lib/os-release"]
	}
	inv.OS = parseOSRelease(rel)
	var pkgs []Package
	if b := fs.Files["var/lib/dpkg/status"]; b != nil {
		pkgs = append(pkgs, ParseDpkgStatus(b)...)
	}
	for k, b := range fs.Files {
		if strings.HasPrefix(k, dpkgStatusDir) {
			pkgs = append(pkgs, ParseDpkgStatus(b)...)
		}
	}
	if b := fs.Files["lib/apk/db/installed"]; b != nil {
		pkgs = append(pkgs, ParseAPKInstalled(b)...)
	}
	for _, k := range []string{"var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite"} {
		if b := fs.Files[k]; b != nil {
			got, err := ParseRPMSqlite(b)
			if err != nil {
				inv.Notes = append(inv.Notes, "the rpm database could not be read: "+err.Error())
			}
			pkgs = append(pkgs, got...)
		}
	}
	for _, k := range []string{"var/lib/rpm/Packages", "var/lib/rpm/Packages.db", "usr/lib/sysimage/rpm/Packages.db"} {
		if fs.Present[k] {
			inv.Notes = append(inv.Notes, "the rpm database is in Berkeley DB or NDB format, which is not read; packages from it are not listed")
		}
	}
	inv.Packages = SortPackages(pkgs)
	return inv
}

func parseOSRelease(b []byte) OSRelease {
	var o OSRelease
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = v
		case "VERSION_ID":
			o.VersionID = v
		case "PRETTY_NAME":
			o.Pretty = v
		}
	}
	return o
}
