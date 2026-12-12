// Package airgap is the offline bundle for an air-gapped deployment (PRD
// 36, P2): a monthly bundle carrying the vulnerability feed (the
// catalogue, the CISA KEV list, CVSS/EPSS scores), the month's patch
// catalogue listing and an agent update; and an emergency KEV bundle
// (decision Q-09) that carries only the KEV list, for the days between
// monthly bundles when CISA adds an actively exploited vulnerability.
//
// A bundle is a tar file:
//
//	manifest.json   what the bundle is, when it expires, every other file
//	                with its SHA-256 and size
//	manifest.sig    base64 ed25519 signature over manifest.json's bytes
//	sections/*.json the feed sections
//	agent/<binary>  agent update binaries, when the bundle carries one
//
// It is exported by a connected deployment, signed with that deployment's
// patch signing key, carried across the gap, and imported where that key
// is registered as a trusted key (the same trust list that admits signed
// patch bundles). Every file is checked against the signed manifest before
// anything is applied, and an expired bundle is refused: a feed that old
// would make the console say "no known exploited vulnerabilities" about a
// list nobody has updated.
package airgap

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Format is the manifest format string.
const Format = "dssone-offline-bundle/1"

// Bundle kinds.
const (
	KindMonthly      = "monthly"
	KindKEVEmergency = "kev_emergency"
)

// Section file names.
const (
	SectionVuln   = "sections/vuln_catalogue.json"
	SectionKEV    = "sections/kev.json"
	SectionScores = "sections/cve_scores.json"
	SectionPatch  = "sections/patch_catalogue.json"
)

// Validity a bundle is issued with, and the age at which the console calls
// the feed stale.
const (
	MonthlyValidity   = 45 * 24 * time.Hour
	EmergencyValidity = 14 * 24 * time.Hour
	StaleAfter        = 35 * 24 * time.Hour
	MaxValidity       = 90 * 24 * time.Hour
)

// Limits on what is read.
const (
	maxManifest    = 1 << 20
	maxSection     = 32 << 20
	maxAgentBinary = 512 << 20
	maxFiles       = 64
)

// FileEntry is one file the manifest vouches for.
type FileEntry struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// CatalogueEntry is one patch package released in the bundle's month. The
// package bytes travel as signed patch bundles through patch intake; the
// listing tells the importing side what to expect.
type CatalogueEntry struct {
	PackageID string   `json:"package_id"`
	Title     string   `json:"title"`
	SHA256    string   `json:"sha256,omitempty"`
	CVEs      []string `json:"cves,omitempty"`
}

// Manifest is manifest.json.
type Manifest struct {
	Format    string      `json:"format"`
	Kind      string      `json:"kind"`
	BundleID  string      `json:"bundle_id"`
	IssuedAt  time.Time   `json:"issued_at"`
	ExpiresAt time.Time   `json:"expires_at"`
	KeyID     string      `json:"key_id"`
	Issuer    string      `json:"issuer,omitempty"`
	Files     []FileEntry `json:"files"`
	// AgentVersion is the agent release carried under agent/, if any.
	AgentVersion string `json:"agent_version,omitempty"`
}

var (
	agentFileRE = regexp.MustCompile(`^agent/dssone-agent-(windows-(amd64|arm64|386)\.exe|(darwin|linux)-(amd64|arm64))$`)
	shaRE       = regexp.MustCompile(`^[a-f0-9]{64}$`)
	versionRE   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)
)

func allowedName(n string) bool {
	switch n {
	case SectionVuln, SectionKEV, SectionScores, SectionPatch:
		return true
	}
	return agentFileRE.MatchString(n)
}

// Check validates a manifest's shape and its validity window at now.
func (m Manifest) Check(now time.Time) error {
	if m.Format != Format {
		return errors.New("airgap: not an offline bundle manifest")
	}
	if m.BundleID == "" || len(m.BundleID) > 64 {
		return errors.New("airgap: the bundle has no id")
	}
	if !m.ExpiresAt.After(m.IssuedAt) || m.ExpiresAt.Sub(m.IssuedAt) > MaxValidity {
		return errors.New("airgap: the bundle's validity window is not acceptable")
	}
	if now.Before(m.IssuedAt.Add(-24 * time.Hour)) {
		return errors.New("airgap: the bundle is issued in the future; check this server's clock")
	}
	if !now.Before(m.ExpiresAt) {
		return fmt.Errorf("airgap: the bundle expired on %s; export a new one", m.ExpiresAt.UTC().Format("2006-01-02"))
	}
	if len(m.Files) == 0 || len(m.Files) > maxFiles {
		return errors.New("airgap: the bundle lists no files, or too many")
	}
	seen := map[string]bool{}
	hasAgent := false
	for _, f := range m.Files {
		if !allowedName(f.Name) || seen[f.Name] || !shaRE.MatchString(f.SHA256) || f.Size < 0 {
			return fmt.Errorf("airgap: the manifest lists %q, which is not a bundle file", f.Name)
		}
		seen[f.Name] = true
		if strings.HasPrefix(f.Name, "agent/") {
			hasAgent = true
		}
	}
	switch m.Kind {
	case KindMonthly:
	case KindKEVEmergency:
		if !seen[SectionKEV] || hasAgent || seen[SectionPatch] {
			return errors.New("airgap: an emergency KEV bundle carries the KEV list and nothing to install")
		}
	default:
		return errors.New("airgap: the bundle kind is monthly or kev_emergency")
	}
	if hasAgent != (m.AgentVersion != "") || (m.AgentVersion != "" && !versionRE.MatchString(m.AgentVersion)) {
		return errors.New("airgap: agent binaries and the agent version go together")
	}
	return nil
}

// Source is one file to put in a bundle.
type Source struct {
	Name string
	Open func() (io.ReadCloser, error)
	Size int64
}

// Write writes a bundle: it hashes each source, writes the manifest and its
// signature first, then the files. sign returns the signature bytes over the
// manifest bytes.
func Write(w io.Writer, m Manifest, srcs []Source, sign func([]byte) ([]byte, error)) error {
	m.Format = Format
	m.Files = nil
	for _, s := range srcs {
		if !allowedName(s.Name) {
			return fmt.Errorf("airgap: %q is not a bundle file", s.Name)
		}
		rc, err := s.Open()
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, rc)
		rc.Close()
		if err != nil {
			return err
		}
		m.Files = append(m.Files, FileEntry{Name: s.Name, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n})
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Name < m.Files[j].Name })
	if err := m.Check(m.IssuedAt); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	sig, err := sign(raw)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(w)
	put := func(name string, size int64, r io.Reader) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: size, ModTime: m.IssuedAt, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := io.Copy(tw, r)
		return err
	}
	if err := put("manifest.json", int64(len(raw)), strings.NewReader(string(raw))); err != nil {
		return err
	}
	sigText := []byte(encodeB64(sig))
	if err := put("manifest.sig", int64(len(sigText)), strings.NewReader(string(sigText))); err != nil {
		return err
	}
	byName := map[string]Source{}
	for _, s := range srcs {
		byName[s.Name] = s
	}
	for _, f := range m.Files {
		rc, err := byName[f.Name].Open()
		if err != nil {
			return err
		}
		err = put(f.Name, f.Size, io.LimitReader(rc, f.Size))
		rc.Close()
		if err != nil {
			return err
		}
	}
	return tw.Close()
}

// Opened is a verified bundle: its manifest, its sections in memory and
// its agent binaries in a temporary directory the caller removes.
type Opened struct {
	Manifest Manifest
	Sections map[string][]byte
	AgentDir string
	// Agent maps a binary's file name (without agent/) to its SHA-256.
	Agent map[string]string
}

// Close removes the temporary agent directory.
func (o *Opened) Close() {
	if o != nil && o.AgentDir != "" {
		os.RemoveAll(o.AgentDir)
	}
}

// Open reads a bundle, verifying the manifest signature with verify (which
// is given the manifest's bytes, its decoded signature and the key id it
// names) before any other file is read, and every file against the
// manifest. A file not listed, a listed file missing, or any mismatch fails
// the whole bundle.
func Open(r io.Reader, now time.Time, verify func(manifest, sig []byte, keyID string) error) (*Opened, error) {
	tr := tar.NewReader(r)
	next := func(want string, limit int64) ([]byte, error) {
		h, err := tr.Next()
		if err != nil || h.Name != want || h.Size > limit {
			return nil, fmt.Errorf("airgap: the bundle must begin with %s", want)
		}
		return io.ReadAll(io.LimitReader(tr, limit))
	}
	raw, err := next("manifest.json", maxManifest)
	if err != nil {
		return nil, err
	}
	sigText, err := next("manifest.sig", 4096)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, errors.New("airgap: the manifest is not readable")
	}
	sig, err := decodeB64(strings.TrimSpace(string(sigText)))
	if err != nil {
		return nil, errors.New("airgap: the signature is not readable")
	}
	if err := verify(raw, sig, m.KeyID); err != nil {
		return nil, fmt.Errorf("airgap: the bundle's signature does not verify under a trusted key: %w", err)
	}
	if err := m.Check(now); err != nil {
		return nil, err
	}
	want := map[string]FileEntry{}
	for _, f := range m.Files {
		want[f.Name] = f
	}
	o := &Opened{Manifest: m, Sections: map[string][]byte{}, Agent: map[string]string{}}
	ok := false
	defer func() {
		if !ok {
			o.Close()
		}
	}()
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("airgap: %w", err)
		}
		name := path.Clean(h.Name)
		f, listed := want[name]
		if !listed || h.Typeflag != tar.TypeReg || h.Size != f.Size {
			return nil, fmt.Errorf("airgap: %q is not listed in the signed manifest", h.Name)
		}
		delete(want, name)
		hash := sha256.New()
		if strings.HasPrefix(name, "agent/") {
			if f.Size > maxAgentBinary {
				return nil, errors.New("airgap: an agent binary larger than 512 MB")
			}
			if o.AgentDir == "" {
				if o.AgentDir, err = os.MkdirTemp("", "dssone-airgap-"); err != nil {
					return nil, err
				}
			}
			base := strings.TrimPrefix(name, "agent/")
			out, err := os.OpenFile(filepath.Join(o.AgentDir, base), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644) // #nosec G302 -- a downloadable agent file, public by design
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(io.MultiWriter(out, hash), io.LimitReader(tr, f.Size))
			out.Close()
			if err != nil {
				return nil, err
			}
			o.Agent[base] = f.SHA256
		} else {
			if f.Size > maxSection {
				return nil, errors.New("airgap: a section larger than 32 MB")
			}
			b, err := io.ReadAll(io.TeeReader(io.LimitReader(tr, f.Size), hash))
			if err != nil {
				return nil, err
			}
			o.Sections[name] = b
		}
		if hex.EncodeToString(hash.Sum(nil)) != f.SHA256 {
			return nil, fmt.Errorf("airgap: %s does not match the signed manifest", name)
		}
	}
	if len(want) > 0 {
		return nil, errors.New("airgap: the bundle is missing files its manifest lists")
	}
	ok = true
	return o, nil
}

// InstallAgentRelease copies a verified bundle's agent binaries into a new
// release directory under distDir (<distDir>/offline-<version>), with the
// VERSION and SHA256SUMS files the agent-update catalogue reads. An
// existing directory for the version is left alone.
func (o *Opened) InstallAgentRelease(distDir string) (string, error) {
	if o.Manifest.AgentVersion == "" || len(o.Agent) == 0 {
		return "", nil
	}
	if distDir == "" {
		return "", errors.New("airgap: this server has no agent distribution directory")
	}
	dir := filepath.Join(distDir, "offline-"+o.Manifest.AgentVersion)
	if _, err := os.Stat(dir); err == nil {
		return dir, nil
	}
	tmp, err := os.MkdirTemp(distDir, ".offline-")
	if err != nil {
		return "", fmt.Errorf("airgap: the agent distribution directory is not writable: %w", err)
	}
	var sums []string
	for name, sum := range o.Agent {
		src, err := os.Open(filepath.Join(o.AgentDir, name))
		if err != nil {
			os.RemoveAll(tmp)
			return "", err
		}
		dst, err := os.OpenFile(filepath.Join(tmp, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755) // #nosec G302 -- a downloadable agent file, public by design
		if err == nil {
			_, err = io.Copy(dst, src)
			dst.Close()
		}
		src.Close()
		if err != nil {
			os.RemoveAll(tmp)
			return "", err
		}
		sums = append(sums, sum+"  "+name)
	}
	sort.Strings(sums)
	if err := os.WriteFile(filepath.Join(tmp, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o644); err != nil { // #nosec G306 -- the checksum list and version are public with the agent files
		os.RemoveAll(tmp)
		return "", err
	}
	if err := os.WriteFile(filepath.Join(tmp, "VERSION"), []byte(o.Manifest.AgentVersion+"\n"), 0o644); err != nil { // #nosec G306 -- the checksum list and version are public with the agent files
		os.RemoveAll(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dir); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	return dir, nil
}

// Freshness is the console's staleness answer.
type Freshness struct {
	// LastIssuedAt is when the newest imported feed was issued (an offline
	// bundle's issue date, or the catalogue's import time on a connected
	// deployment).
	LastIssuedAt *time.Time `json:"last_issued_at,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	Stale        bool       `json:"stale"`
	Reason       string     `json:"reason,omitempty"`
}

// Assess says whether the feed is stale at now. Nothing imported is not
// reported stale here: the vulnerability page already says "no catalogue".
func Assess(now time.Time, lastIssued, expires *time.Time) Freshness {
	f := Freshness{LastIssuedAt: lastIssued, ExpiresAt: expires}
	switch {
	case lastIssued == nil:
	case expires != nil && !now.Before(*expires):
		f.Stale, f.Reason = true, "the last offline bundle expired on "+expires.UTC().Format("2006-01-02")+"; import this month's bundle"
	case now.Sub(*lastIssued) > StaleAfter:
		f.Stale, f.Reason = true, fmt.Sprintf("the vulnerability catalogue is %d days old; import a newer bundle", int(now.Sub(*lastIssued).Hours()/24))
	}
	return f
}
