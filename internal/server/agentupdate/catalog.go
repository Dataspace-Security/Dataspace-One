package agentupdate

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/agentversion"
)

// The releases an update can be started with come from the agent-dist
// directory the console already serves the installer from (-agent-dist-dir,
// see api.WithAgentDist): its SHA256SUMS names the binaries, and its version
// is the first line of a VERSION file, or the "version:" line of the
// BUILD-INFO scripts/build-release.sh writes. Nothing new to publish.
//
// Older releases can sit beside it, one per subdirectory laid out the same
// way (<dir>/<anything>/SHA256SUMS and VERSION), so a rollback can still
// download the version it restores. Without them, a rollback relies on the
// previous binary each agent keeps on disk.

// agentBinaryRe is every binary an update may install: the service binary
// for each platform. Not the windowed per-user build, which does not update
// itself.
var agentBinaryRe = regexp.MustCompile(`^dssone-agent-(windows-(amd64|arm64|386)\.exe|(darwin|linux)-(amd64|arm64))$`)

// updateFile reports whether name is a file an update of version may hand
// out: a service binary, or the release's installer package (.deb, .rpm,
// .msi, .pkg), which an agent installed from that package takes instead so
// its package manager stays in charge of the files (agentversion.ChoosePackage).
// Both are listed in the signed descriptor with their SHA-256.
func updateFile(name, version string) bool {
	return agentBinaryRe.MatchString(name) || agentversion.ReleasePackage(name, version)
}

// ErrUnknownRelease is a version the agent-dist directory does not hold.
var ErrUnknownRelease = errors.New("agentupdate: no such agent release on this server")

// Release is one version of the agent the server can hand out.
type Release struct {
	Version string `json:"version"`
	// Channel is "stable" or "beta" (PRD 31): a CHANNEL file in the release
	// directory says which, and with none a pre-release version (one with a
	// "-beta", "-rc" or "-alpha" suffix) is beta and anything else stable.
	Channel string `json:"channel"`
	// Files maps each platform's file name to the SHA-256 SHA256SUMS gives.
	Files map[string]string `json:"files"`
	dir   string
}

// Catalog reads the releases in an agent-dist directory. It reads the disk
// on every call: the directory is a handful of small files, baked into the
// image, and a server that cached it would go on offering a release someone
// removed.
type Catalog struct {
	dir string
}

// NewCatalog returns a catalog over dir; nil for an empty dir, which every
// caller treats as "no releases".
func NewCatalog(dir string) *Catalog {
	if dir == "" {
		return nil
	}
	return &Catalog{dir: dir}
}

// Releases lists every release, newest first where the versions can be
// ordered.
func (c *Catalog) Releases() ([]Release, error) {
	if c == nil {
		return nil, nil
	}
	var out []Release
	if r, ok, err := readRelease(c.dir); err != nil {
		return nil, err
	} else if ok {
		out = append(out, r)
	}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return nil, fmt.Errorf("agentupdate: read %s: %w", c.dir, err)
	}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		r, ok, err := readRelease(filepath.Join(c.dir, e.Name()))
		if err != nil || !ok {
			// One unreadable old release must not hide the current one.
			continue
		}
		dup := false
		for _, have := range out {
			if have.Version == r.Version {
				dup = true
			}
		}
		if !dup {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		c, ok := agentversion.Compare(out[i].Version, out[j].Version)
		return ok && c > 0
	})
	return out, nil
}

// Release finds one version.
func (c *Catalog) Release(version string) (Release, error) {
	rels, err := c.Releases()
	if err != nil {
		return Release{}, err
	}
	for _, r := range rels {
		if r.Version == version {
			return r, nil
		}
	}
	return Release{}, ErrUnknownRelease
}

// Open opens one file of one release for download. Only names the release's
// SHA256SUMS lists are served.
func (c *Catalog) Open(version, file string) (*os.File, error) {
	if !agentversion.ValidName(version) || !updateFile(file, version) {
		return nil, ErrUnknownRelease
	}
	r, err := c.Release(version)
	if err != nil {
		return nil, err
	}
	if _, ok := r.Files[file]; !ok {
		return nil, ErrUnknownRelease
	}
	return os.Open(filepath.Join(r.dir, file))
}

// Verify hashes every file of the release and checks it against SHA256SUMS.
// Run when an update starts, so the sums the server signs are the sums of
// the bytes it will serve, not only what a text file says.
func (r Release) Verify() error {
	for name, want := range r.Files {
		got, err := fileSHA256(filepath.Join(r.dir, name))
		if err != nil {
			return fmt.Errorf("agentupdate: %s %s: %w", r.Version, name, err)
		}
		if got != want {
			return fmt.Errorf("agentupdate: %s %s does not match its SHA256SUMS entry", r.Version, name)
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// readRelease reads one release directory. ok is false for a directory that
// is not one: no version, or no agent binaries listed.
func readRelease(dir string) (Release, bool, error) {
	version, err := readVersion(dir)
	if err != nil || version == "" {
		return Release{}, false, nil
	}
	if !agentversion.ValidName(version) {
		return Release{}, false, fmt.Errorf("agentupdate: %s names version %q, which is not a usable version", dir, version)
	}
	f, err := os.Open(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return Release{}, false, nil
	}
	defer f.Close()

	r := Release{Version: version, Channel: readChannel(dir, version), Files: map[string]string{}, dir: dir}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		sum := strings.ToLower(fields[0])
		if !updateFile(name, version) || len(sum) != 64 {
			continue
		}
		if _, err := hex.DecodeString(sum); err != nil {
			continue
		}
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || !info.Mode().IsRegular() {
			continue
		}
		r.Files[name] = sum
	}
	if err := sc.Err(); err != nil {
		return Release{}, false, err
	}
	if !hasBinary(r.Files) {
		// Packages alone are not a release: every platform's plain binary
		// is what an agent not installed from a package takes.
		return Release{}, false, nil
	}
	return r, true, nil
}

// The release channels (PRD 31).
const (
	ChannelStable = "stable"
	ChannelBeta   = "beta"
)

// readChannel is the CHANNEL file's first line when it names a channel,
// else beta for a pre-release version and stable for the rest. An
// unreadable or unknown CHANNEL is beta: when in doubt, a build reaches
// fewer devices, not more.
func readChannel(dir, version string) string {
	if b, err := os.ReadFile(filepath.Join(dir, "CHANNEL")); err == nil {
		line, _, _ := strings.Cut(string(b), "\n")
		switch strings.ToLower(strings.TrimSpace(line)) {
		case ChannelStable:
			return ChannelStable
		default:
			return ChannelBeta
		}
	}
	v := strings.ToLower(version)
	for _, tag := range []string{"-beta", "-rc", "-alpha", "-pre"} {
		if strings.Contains(v, tag) {
			return ChannelBeta
		}
	}
	return ChannelStable
}

// readVersion is VERSION's first line, else BUILD-INFO's "version:" line.
func readVersion(dir string) (string, error) {
	if b, err := os.ReadFile(filepath.Join(dir, "VERSION")); err == nil {
		line, _, _ := strings.Cut(string(b), "\n")
		return strings.TrimSpace(line), nil
	}
	b, err := os.ReadFile(filepath.Join(dir, "BUILD-INFO"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "version:"); ok {
			return strings.TrimSpace(v), nil
		}
	}
	return "", nil
}

func hasBinary(files map[string]string) bool {
	for name := range files {
		if agentBinaryRe.MatchString(name) {
			return true
		}
	}
	return false
}

// IsBinary reports whether a release file is a plain agent binary rather than
// an installer package. The offline bundle carries binaries only.
func IsBinary(name string) bool { return agentBinaryRe.MatchString(name) }
