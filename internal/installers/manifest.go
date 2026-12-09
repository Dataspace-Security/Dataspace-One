// Package installers describes the agent's packaged installers (the Windows
// MSI, the macOS .pkg and the Linux .deb/.rpm) in the agent download directory,
// in a manifest the release build writes and the server serves.
//
// The manifest exists to answer one question truthfully: is this file signed?
// A signature is only recorded when the build's own verification step checked
// the exact bytes (signtool verify, pkgutil --check-signature plus stapler
// validate, rpm -K, gpg --verify) and wrote a line for them in SIGNATURES:
//
//	<sha256>  <file>  <scheme>  <how it was verified>
//
// Build binds that line to the file by its hash. A file rebuilt or swapped
// after it was verified no longer matches, and Build refuses rather than
// carrying the claim over to bytes nobody checked. A file with no line is
// unsigned, and the manifest says so.
//
// Load, on the server, checks every entry against the file on disk and against
// SHA256SUMS, so a manifest left over from another build cannot describe the
// files beside it.
package installers

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ManifestName is the manifest's file name in the agent download directory.
const ManifestName = "installers.json"

// SignaturesName is the verification record the signing steps write.
const SignaturesName = "SIGNATURES"

// SumsName is the checksum list the install scripts verify downloads against.
const SumsName = "SHA256SUMS"

// Schema is the manifest format version.
const Schema = 1

// Signature schemes a SIGNATURES line may name.
const (
	SchemeAuthenticode = "authenticode"           // signtool / osslsigncode
	SchemeDeveloperID  = "developer-id"           // productsign, not notarized
	SchemeNotarized    = "developer-id+notarized" // productsign + notarytool + stapler
	SchemeGPG          = "gpg"                    // rpm --addsign, debsigs, a signed repository
	// SchemeAptRepo is a .deb authenticated by the signed apt repository: the
	// verified InRelease carries the hash of Packages, which carries the hash
	// of the .deb. apt checks exactly that chain, not a per-file signature.
	SchemeAptRepo = "apt-repository"
)

var schemes = map[string]bool{
	SchemeAuthenticode: true,
	SchemeDeveloperID:  true,
	SchemeNotarized:    true,
	SchemeGPG:          true,
	// Not accepted in SIGNATURES: Build derives it, never a signing step.
}

var manifestSchemes = map[string]bool{
	SchemeAuthenticode: true,
	SchemeDeveloperID:  true,
	SchemeNotarized:    true,
	SchemeGPG:          true,
	SchemeAptRepo:      true,
}

// Installer is one packaged installer.
type Installer struct {
	File    string `json:"file"`
	Kind    string `json:"kind"` // msi | pkg | deb | rpm
	OS      string `json:"os"`   // windows | macos | linux
	Arch    string `json:"arch"` // amd64 | arm64 | universal
	Version string `json:"version"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	// Signature is what the build verified, never what it hoped for.
	Signature Signature `json:"signature"`
}

// Signature is an installer's or a repository's verified signing state.
type Signature struct {
	Signed bool `json:"signed"`
	// Scheme is one of the Scheme constants; empty when unsigned.
	Scheme string `json:"scheme,omitempty"`
	// Notarized is true only for a macOS package Apple notarized and the
	// build stapled and validated.
	Notarized bool `json:"notarized,omitempty"`
	// VerifiedBy is the check the build ran on these bytes.
	VerifiedBy string `json:"verified_by,omitempty"`
}

// Repository is package-manager metadata published beside the packages: an
// apt flat repository or a yum/dnf repository, both rooted at the download
// directory itself so the packages need no second copy.
type Repository struct {
	Kind string `json:"kind"` // apt | yum
	// Files are the metadata files, relative to the directory.
	Files []string `json:"files"`
	// Key is the public key file clients import, when the repository is signed.
	Key       string    `json:"key,omitempty"`
	Signature Signature `json:"signature"`
}

// Manifest is installers.json.
type Manifest struct {
	Schema       int          `json:"schema"`
	Version      string       `json:"version"`
	Installers   []Installer  `json:"installers"`
	Repositories []Repository `json:"repositories,omitempty"`
}

// The installer names the build produces (scripts/build-msi.sh via the
// workflows, build-macos-pkg.sh, build-macos-dmg.sh, build-linux-packages.sh).
// Anything else in the directory is not an installer.
var (
	msiRe = regexp.MustCompile(`^DataspaceOneAgent-(x64|arm64)\.msi$`)
	// setupRe is the double-click Windows installer (cmd/dssone-setup): the
	// MSI inside a program the server stamps with the enrolment code.
	setupRe = regexp.MustCompile(`^DSSOneSetup-(x64|arm64)\.exe$`)
	pkgRe   = regexp.MustCompile(`^DataspaceOneAgent-([0-9]+\.[0-9]+\.[0-9]+)\.pkg$`)
	// G-122: the manual-download macOS pair. The .dmg is what a person
	// double-clicks; the .zip is the same binaries for a machine that refuses
	// to attach disk images. Both hold universal binaries.
	dmgRe = regexp.MustCompile(`^DataspaceOneAgent-([0-9]+\.[0-9]+\.[0-9]+)\.dmg$`)
	zipRe = regexp.MustCompile(`^DataspaceOneAgent-([0-9]+\.[0-9]+\.[0-9]+)\.zip$`)
	debRe = regexp.MustCompile(`^dssone-agent_([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+_(amd64|arm64)\.deb$`)
	rpmRe = regexp.MustCompile(`^dssone-agent-([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+\.(x86_64|aarch64)\.rpm$`)
)

// Repository metadata and keys the server may serve. Names come from
// scripts/build-linux-repo.sh.
var (
	aptFiles  = []string{"Packages", "Packages.gz", "Release", "Release.gpg", "InRelease"}
	repoKeyRe = regexp.MustCompile(`^(dssone-archive-keyring\.gpg|RPM-GPG-KEY-dssone)$`)
	yumFileRe = regexp.MustCompile(`^repodata/[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// IsInstallerName reports whether name is a file name the build gives an
// installer.
func IsInstallerName(name string) bool {
	_, ok := classify(name)
	return ok
}

// IsRepoName reports whether name is repository metadata or a repository key
// the server may serve.
func IsRepoName(name string) bool {
	for _, f := range aptFiles {
		if name == f {
			return true
		}
	}
	return repoKeyRe.MatchString(name) || (yumFileRe.MatchString(name) && !strings.Contains(name, ".."))
}

// classify returns the kind, system, architecture and version a name implies.
func classify(name string) (Installer, bool) {
	if m := msiRe.FindStringSubmatch(name); m != nil {
		arch := map[string]string{"x64": "amd64", "arm64": "arm64"}[m[1]]
		return Installer{File: name, Kind: "msi", OS: "windows", Arch: arch}, true
	}
	if m := setupRe.FindStringSubmatch(name); m != nil {
		arch := map[string]string{"x64": "amd64", "arm64": "arm64"}[m[1]]
		return Installer{File: name, Kind: "exe", OS: "windows", Arch: arch}, true
	}
	if m := pkgRe.FindStringSubmatch(name); m != nil {
		return Installer{File: name, Kind: "pkg", OS: "macos", Arch: "universal", Version: m[1]}, true
	}
	if m := dmgRe.FindStringSubmatch(name); m != nil {
		return Installer{File: name, Kind: "dmg", OS: "macos", Arch: "universal", Version: m[1]}, true
	}
	if m := zipRe.FindStringSubmatch(name); m != nil {
		return Installer{File: name, Kind: "zip", OS: "macos", Arch: "universal", Version: m[1]}, true
	}
	if m := debRe.FindStringSubmatch(name); m != nil {
		return Installer{File: name, Kind: "deb", OS: "linux", Arch: m[2], Version: m[1]}, true
	}
	if m := rpmRe.FindStringSubmatch(name); m != nil {
		arch := map[string]string{"x86_64": "amd64", "aarch64": "arm64"}[m[2]]
		return Installer{File: name, Kind: "rpm", OS: "linux", Arch: arch, Version: m[1]}, true
	}
	return Installer{}, false
}

// verified is one SIGNATURES line.
type verified struct {
	sha256, scheme, by string
}

// readSignatures parses dir/SIGNATURES; a missing file means nothing is signed.
func readSignatures(dir string) (map[string]verified, error) {
	f, err := os.Open(filepath.Join(dir, SignaturesName))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]verified{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]verified{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			return nil, fmt.Errorf("%s line %d: want <sha256> <file> <scheme> <verified by>", SignaturesName, n)
		}
		sum, name, scheme := strings.ToLower(fields[0]), fields[1], fields[2]
		if !isHexSHA256(sum) {
			return nil, fmt.Errorf("%s line %d: %q is not a SHA-256", SignaturesName, n, fields[0])
		}
		if !schemes[scheme] {
			return nil, fmt.Errorf("%s line %d: unknown scheme %q", SignaturesName, n, scheme)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("%s line %d: %s listed twice", SignaturesName, n, name)
		}
		out[name] = verified{sha256: sum, scheme: scheme, by: strings.Join(fields[3:], " ")}
	}
	return out, sc.Err()
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// signatureFor binds a SIGNATURES line to the file's actual hash.
func signatureFor(name, sum string, sigs map[string]verified) (Signature, error) {
	v, ok := sigs[name]
	if !ok {
		return Signature{}, nil
	}
	if v.sha256 != sum {
		return Signature{}, fmt.Errorf("%s records a verified signature for %s with SHA-256 %s, but the file is %s: it changed after it was verified", SignaturesName, name, v.sha256, sum)
	}
	return Signature{
		Signed:     true,
		Scheme:     v.scheme,
		Notarized:  v.scheme == SchemeNotarized,
		VerifiedBy: v.by,
	}, nil
}

// HashFile returns a file's size and hex SHA-256.
func HashFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// Build scans dir for installers and repository metadata and returns the
// manifest for them. version is the release version (x.y.z); the MSI's name
// carries none, so it takes this one.
func Build(dir, version string) (*Manifest, error) {
	sigs, err := readSignatures(dir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	m := &Manifest{Schema: Schema, Version: version, Installers: []Installer{}}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		inst, ok := classify(e.Name())
		if !ok {
			continue
		}
		size, sum, err := HashFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		inst.Size, inst.SHA256 = size, sum
		if inst.Version == "" {
			inst.Version = version
		}
		if inst.Signature, err = signatureFor(e.Name(), sum, sigs); err != nil {
			return nil, err
		}
		if err := checkSignature(inst.File, inst.Signature, inst.Kind); err != nil {
			return nil, err
		}
		m.Installers = append(m.Installers, inst)
	}
	sort.Slice(m.Installers, func(i, j int) bool { return m.Installers[i].File < m.Installers[j].File })

	// A SIGNATURES line for a file that is not here is a claim about nothing;
	// say so rather than drop it quietly.
	for name := range sigs {
		if !exists(dir, name) {
			return nil, fmt.Errorf("%s lists %s, which is not in %s", SignaturesName, name, dir)
		}
	}

	if m.Repositories, err = buildRepos(dir, sigs); err != nil {
		return nil, err
	}
	if err := markRepoSignedDebs(dir, m); err != nil {
		return nil, err
	}
	return m, nil
}

// markRepoSignedDebs marks each unsigned .deb as authenticated by the apt
// repository when, and only when, the repository's InRelease was verified,
// InRelease lists the SHA-256 of the Packages file beside it, and Packages
// lists this .deb with its SHA-256.
func markRepoSignedDebs(dir string, m *Manifest) error {
	var apt *Repository
	for i := range m.Repositories {
		if m.Repositories[i].Kind == "apt" && m.Repositories[i].Signature.Signed {
			apt = &m.Repositories[i]
		}
	}
	if apt == nil {
		return nil
	}
	inRelease, err := os.ReadFile(filepath.Join(dir, "InRelease"))
	if err != nil {
		return err
	}
	_, pkgSum, err := HashFile(filepath.Join(dir, "Packages"))
	if err != nil {
		return err
	}
	if !releaseListsSHA256(string(inRelease), "Packages", pkgSum) {
		return fmt.Errorf("the signed InRelease does not list the SHA-256 of Packages; rebuild the apt metadata")
	}
	debs, err := packagesSHA256(filepath.Join(dir, "Packages"))
	if err != nil {
		return err
	}
	for i, inst := range m.Installers {
		if inst.Kind != "deb" || inst.Signature.Signed {
			continue
		}
		if debs[inst.File] == inst.SHA256 {
			m.Installers[i].Signature = Signature{
				Signed:     true,
				Scheme:     SchemeAptRepo,
				VerifiedBy: apt.Signature.VerifiedBy + "; Packages SHA256",
			}
		}
	}
	return nil
}

// releaseListsSHA256 reports whether a Release/InRelease body's SHA256
// section lists name with sum.
func releaseListsSHA256(body, name, sum string) bool {
	in := false
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, " ") {
			in = line == "SHA256:"
			continue
		}
		f := strings.Fields(line)
		if in && len(f) == 3 && f[2] == name && strings.EqualFold(f[0], sum) {
			return true
		}
	}
	return false
}

// packagesSHA256 maps each Filename in an apt Packages file (without a
// leading "./") to its SHA256 field.
func packagesSHA256(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, stanza := range strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n\n") {
		var file, sum string
		for _, line := range strings.Split(stanza, "\n") {
			switch {
			case strings.HasPrefix(line, "Filename:"):
				file = strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, "Filename:")), "./")
			case strings.HasPrefix(line, "SHA256:"):
				sum = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "SHA256:")))
			}
		}
		if file != "" && sum != "" && !strings.Contains(file, "/") {
			out[file] = sum
		}
	}
	return out, nil
}

// buildRepos describes the apt and yum metadata in dir, when there is any.
// An apt repository is signed when its InRelease was verified; a yum one when
// repodata/repomd.xml.asc was.
func buildRepos(dir string, sigs map[string]verified) ([]Repository, error) {
	var out []Repository
	if exists(dir, "Packages") && exists(dir, "Release") {
		r := Repository{Kind: "apt"}
		for _, f := range aptFiles {
			if exists(dir, f) {
				r.Files = append(r.Files, f)
			}
		}
		sig, err := repoSignature(dir, "InRelease", sigs)
		if err != nil {
			return nil, err
		}
		r.Signature = sig
		if sig.Signed && exists(dir, "dssone-archive-keyring.gpg") {
			r.Key = "dssone-archive-keyring.gpg"
		}
		out = append(out, r)
	}
	if exists(dir, "repodata/repomd.xml") {
		r := Repository{Kind: "yum"}
		entries, err := os.ReadDir(filepath.Join(dir, "repodata"))
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			name := "repodata/" + e.Name()
			if e.Type().IsRegular() && IsRepoName(name) {
				r.Files = append(r.Files, name)
			}
		}
		sort.Strings(r.Files)
		sig, err := repoSignature(dir, "repodata/repomd.xml.asc", sigs)
		if err != nil {
			return nil, err
		}
		r.Signature = sig
		if sig.Signed && exists(dir, "RPM-GPG-KEY-dssone") {
			r.Key = "RPM-GPG-KEY-dssone"
		}
		out = append(out, r)
	}
	return out, nil
}

func repoSignature(dir, name string, sigs map[string]verified) (Signature, error) {
	if !exists(dir, name) {
		if _, claimed := sigs[name]; claimed {
			return Signature{}, fmt.Errorf("%s lists %s, which is not in %s", SignaturesName, name, dir)
		}
		return Signature{}, nil
	}
	_, sum, err := HashFile(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil {
		return Signature{}, err
	}
	sig, err := signatureFor(name, sum, sigs)
	if err != nil {
		return Signature{}, err
	}
	return sig, checkSignature(name, sig, "")
}

func exists(dir, name string) bool {
	info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name)))
	return err == nil && info.Mode().IsRegular()
}

// Encode renders m as installers.json: indented, with a trailing newline.
func Encode(m *Manifest) ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Write writes m to dir/installers.json.
func Write(dir string, m *Manifest) error {
	b, err := Encode(m)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ManifestName), b, 0o644) // #nosec G306 -- installers.json is served publicly
}

// Load reads dir/installers.json and checks it against the directory. It
// returns (nil, nil) when there is no manifest: a server whose agent folder
// holds only the raw binaries keeps serving them as before.
//
// It is an error for an entry to name a file that is not an installer, that
// is missing, whose size or SHA-256 differ from the file, or that SHA256SUMS
// does not list with the same hash; for a signature description that cannot
// be true; and for a repository to name a file that is not there. Each would
// have the console describe something other than what a download gets.
func Load(dir string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("%s: %w", ManifestName, err)
	}
	if m.Schema != Schema {
		return nil, fmt.Errorf("%s: schema %d, this server reads %d", ManifestName, m.Schema, Schema)
	}
	sums, err := readSums(dir)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, inst := range m.Installers {
		want, ok := classify(inst.File)
		if !ok {
			return nil, fmt.Errorf("%s: %q is not an installer name", ManifestName, inst.File)
		}
		if seen[inst.File] {
			return nil, fmt.Errorf("%s: %s listed twice", ManifestName, inst.File)
		}
		seen[inst.File] = true
		if inst.Kind != want.Kind || inst.OS != want.OS || inst.Arch != want.Arch {
			return nil, fmt.Errorf("%s: %s is described as %s/%s/%s, its name says %s/%s/%s", ManifestName, inst.File, inst.Kind, inst.OS, inst.Arch, want.Kind, want.OS, want.Arch)
		}
		if err := checkSignature(inst.File, inst.Signature, inst.Kind); err != nil {
			return nil, err
		}
		size, sum, err := HashFile(filepath.Join(dir, inst.File))
		if err != nil {
			return nil, fmt.Errorf("%s lists %s: %w", ManifestName, inst.File, err)
		}
		if size != inst.Size || sum != strings.ToLower(inst.SHA256) {
			return nil, fmt.Errorf("%s: %s does not match the file (size %d, SHA-256 %s); rebuild the manifest", ManifestName, inst.File, size, sum)
		}
		if sums[inst.File] != sum {
			return nil, fmt.Errorf("%s: %s is not in %s with the same SHA-256, so the install scripts would refuse the download", ManifestName, inst.File, SumsName)
		}
		m.Installers[i].SHA256 = sum
	}
	for _, r := range m.Repositories {
		if r.Kind != "apt" && r.Kind != "yum" {
			return nil, fmt.Errorf("%s: unknown repository kind %q", ManifestName, r.Kind)
		}
		if err := checkSignature(r.Kind+" repository", r.Signature, ""); err != nil {
			return nil, err
		}
		names := append([]string{}, r.Files...)
		if r.Key != "" {
			names = append(names, r.Key)
		}
		for _, f := range names {
			if !IsRepoName(f) || !exists(dir, f) {
				return nil, fmt.Errorf("%s: the %s repository lists %q, which is not repository metadata in %s", ManifestName, r.Kind, f, dir)
			}
		}
	}
	// A .deb described as authenticated by the apt repository needs a signed
	// apt repository whose Packages lists it with the same hash.
	var debs map[string]string
	for _, inst := range m.Installers {
		if inst.Signature.Scheme != SchemeAptRepo {
			continue
		}
		signedApt := false
		for _, r := range m.Repositories {
			signedApt = signedApt || (r.Kind == "apt" && r.Signature.Signed)
		}
		if !signedApt {
			return nil, fmt.Errorf("%s: %s is described as signed by the apt repository, which is not signed", ManifestName, inst.File)
		}
		if debs == nil {
			if debs, err = packagesSHA256(filepath.Join(dir, "Packages")); err != nil {
				return nil, fmt.Errorf("%s: %w", ManifestName, err)
			}
		}
		if debs[inst.File] != inst.SHA256 {
			return nil, fmt.Errorf("%s: the apt repository's Packages does not list %s with its SHA-256", ManifestName, inst.File)
		}
	}
	if m.Installers == nil {
		m.Installers = []Installer{}
	}
	return &m, nil
}

// checkSignature refuses a description that cannot be true: signed with no
// scheme or check, details on an unsigned file, notarized without the
// notarized scheme, or a scheme that does not apply to the package kind
// (kind "" is repository metadata, which only GPG signs).
func checkSignature(what string, s Signature, kind string) error {
	if !s.Signed {
		if s.Scheme != "" || s.Notarized || s.VerifiedBy != "" {
			return fmt.Errorf("%s: %s is unsigned but carries signature details", ManifestName, what)
		}
		return nil
	}
	if !manifestSchemes[s.Scheme] || strings.TrimSpace(s.VerifiedBy) == "" {
		return fmt.Errorf("%s: %s is marked signed without a known scheme and the check that verified it", ManifestName, what)
	}
	if s.Notarized != (s.Scheme == SchemeNotarized) {
		return fmt.Errorf("%s: %s: notarized must match the %s scheme", ManifestName, what, SchemeNotarized)
	}
	allowed := map[string][]string{
		"msi": {SchemeAuthenticode},
		"exe": {SchemeAuthenticode},
		"pkg": {SchemeDeveloperID, SchemeNotarized},
		// The .dmg and .zip are signed with the Developer ID Application
		// identity the binaries carry, and may be notarized (a zip also
		// staples); a .dmg cannot, so a notarized .dmg is not a thing
		// stapler would ever produce -- the notarized state is only
		// claimed for the zip.
		"dmg": {SchemeDeveloperID, SchemeNotarized},
		"zip": {SchemeDeveloperID, SchemeNotarized},
		"deb": {SchemeGPG, SchemeAptRepo},
		"rpm": {SchemeGPG},
		"":    {SchemeGPG},
	}[kind]
	for _, k := range allowed {
		if k == s.Scheme {
			return nil
		}
	}
	return fmt.Errorf("%s: %s cannot be signed with %s", ManifestName, what, s.Scheme)
}

// readSums parses SHA256SUMS into name → hash.
func readSums(dir string) (map[string]string, error) {
	f, err := os.Open(filepath.Join(dir, SumsName))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		out[strings.TrimPrefix(fields[1], "*")] = strings.ToLower(fields[0])
	}
	return out, sc.Err()
}

// Files is every file name the manifest makes servable: the installers and
// the repositories' metadata and keys.
func (m *Manifest) Files() map[string]bool {
	out := map[string]bool{}
	if m == nil {
		return out
	}
	for _, inst := range m.Installers {
		out[inst.File] = true
	}
	for _, r := range m.Repositories {
		for _, f := range r.Files {
			out[f] = true
		}
		if r.Key != "" {
			out[r.Key] = true
		}
	}
	return out
}
