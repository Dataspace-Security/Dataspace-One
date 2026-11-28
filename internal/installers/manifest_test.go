package installers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// dist writes files into a temp dir and a SHA256SUMS listing all of them.
func dist(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	var names []string
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	writeSums(t, dir, names)
	return dir
}

func writeSums(t *testing.T, dir string, names []string) {
	t.Helper()
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(n)))
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString(sum(raw) + "  " + n + "\n")
	}
	if err := os.WriteFile(filepath.Join(dir, SumsName), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeSigs(t *testing.T, dir, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, SignaturesName), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"DataspaceOneAgent-x64.msi":            "msi/windows/amd64/",
		"DataspaceOneAgent-arm64.msi":          "msi/windows/arm64/",
		"DataspaceOneAgent-0.1.7.pkg":          "pkg/macos/universal/0.1.7",
		"dssone-agent_0.1.7-1_amd64.deb":       "deb/linux/amd64/0.1.7",
		"dssone-agent_0.1.7-1_arm64.deb":       "deb/linux/arm64/0.1.7",
		"dssone-agent-0.1.7-1.x86_64.rpm":      "rpm/linux/amd64/0.1.7",
		"dssone-agent-0.1.7-1.aarch64.rpm":     "rpm/linux/arm64/0.1.7",
		"dssone-agent-linux-amd64":             "",
		"DataspaceOneAgent-x64.msi.bak":        "",
		"../DataspaceOneAgent-x64.msi":         "",
		"dssone-agent_0.1.7-1_amd64.deb/../x":  "",
		"dssone-agent-0.1.7-1.x86_64.rpm.asc":  "",
		"DataspaceOneAgent-0.1.7-rc1.pkg":      "",
		"dssone-agent_v0.1.7-1_amd64.deb":      "",
		"dssone-agent-0.1.7-1.i686.rpm":        "",
		"DataspaceOneAgent-x86.msi":            "",
		"repodata/repomd.xml":                  "",
		"dssone-agent_0.1.7-1_amd64.deb\x00ok": "",
	}
	for name, want := range cases {
		inst, ok := classify(name)
		got := ""
		if ok {
			got = inst.Kind + "/" + inst.OS + "/" + inst.Arch + "/" + inst.Version
		}
		if got != want {
			t.Errorf("classify(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestIsRepoName(t *testing.T) {
	for name, want := range map[string]bool{
		"InRelease":                   true,
		"Packages.gz":                 true,
		"repodata/repomd.xml":         true,
		"repodata/repomd.xml.asc":     true,
		"repodata/abc-primary.xml.gz": true,
		"dssone-archive-keyring.gpg":  true,
		"RPM-GPG-KEY-dssone":          true,
		"repodata/../SHA256SUMS":      false,
		"repodata/..":                 false,
		"repodata/.hidden":            false,
		"repodata/a/b":                false,
		"Sources":                     false,
		"SIGNATURES":                  false,
	} {
		if got := IsRepoName(name); got != want {
			t.Errorf("IsRepoName(%q) = %v, want %v", name, got, want)
		}
	}
}

// With no SIGNATURES, every installer is listed as unsigned, with the size,
// SHA-256 and version of the file, and nothing else in the folder is listed.
func TestBuildUnsignedByDefault(t *testing.T) {
	dir := dist(t, map[string]string{
		"DataspaceOneAgent-x64.msi":       "msi-bytes",
		"DataspaceOneAgent-0.1.7.pkg":     "pkg-bytes!",
		"dssone-agent_0.1.7-1_amd64.deb":  "deb",
		"dssone-agent-0.1.7-1.x86_64.rpm": "rpm-bytes",
		"dssone-agent-linux-amd64":        "raw",
		"VERSION":                         "0.1.7\n",
	})
	m, err := Build(dir, "0.1.7")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Installers) != 4 {
		t.Fatalf("installers = %+v", m.Installers)
	}
	for _, inst := range m.Installers {
		if inst.Signature.Signed || inst.Signature.Scheme != "" {
			t.Errorf("%s: %+v, want unsigned", inst.File, inst.Signature)
		}
		if inst.Version != "0.1.7" {
			t.Errorf("%s version %q", inst.File, inst.Version)
		}
	}
	msi := m.Installers[0]
	if msi.File != "DataspaceOneAgent-0.1.7.pkg" && msi.File != "DataspaceOneAgent-x64.msi" {
		t.Fatalf("sorted order: %s", msi.File)
	}
	for _, inst := range m.Installers {
		if inst.File == "DataspaceOneAgent-x64.msi" {
			if inst.Size != 9 || inst.SHA256 != sum([]byte("msi-bytes")) {
				t.Errorf("msi = %+v", inst)
			}
		}
	}
	if len(m.Repositories) != 0 {
		t.Errorf("repositories = %+v", m.Repositories)
	}

	// The unsigned JSON says "signed": false and nothing more.
	b, err := Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"signature": {
        "signed": false
      }`) {
		t.Errorf("encoded:\n%s", b)
	}
}

// A SIGNATURES line marks the file signed only when its hash is the file's.
func TestBuildSignedBindsToHash(t *testing.T) {
	dir := dist(t, map[string]string{
		"DataspaceOneAgent-x64.msi":       "msi-bytes",
		"DataspaceOneAgent-0.1.7.pkg":     "pkg-bytes",
		"dssone-agent-0.1.7-1.x86_64.rpm": "rpm-bytes",
		"dssone-agent_0.1.7-1_amd64.deb":  "deb-bytes",
	})
	writeSigs(t, dir, "# written by the verify steps\n"+
		sum([]byte("msi-bytes"))+"  DataspaceOneAgent-x64.msi  authenticode  signtool verify /pa /v\n"+
		sum([]byte("pkg-bytes"))+"  DataspaceOneAgent-0.1.7.pkg  developer-id+notarized  pkgutil --check-signature; xcrun stapler validate\n"+
		sum([]byte("rpm-bytes"))+"  dssone-agent-0.1.7-1.x86_64.rpm  gpg  rpm -K\n")
	m, err := Build(dir, "0.1.7")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Signature{}
	for _, inst := range m.Installers {
		got[inst.File] = inst.Signature
	}
	if s := got["DataspaceOneAgent-x64.msi"]; !s.Signed || s.Scheme != SchemeAuthenticode || s.VerifiedBy != "signtool verify /pa /v" || s.Notarized {
		t.Errorf("msi %+v", s)
	}
	if s := got["DataspaceOneAgent-0.1.7.pkg"]; !s.Signed || !s.Notarized {
		t.Errorf("pkg %+v", s)
	}
	if s := got["dssone-agent-0.1.7-1.x86_64.rpm"]; !s.Signed || s.Scheme != SchemeGPG {
		t.Errorf("rpm %+v", s)
	}
	if s := got["dssone-agent_0.1.7-1_amd64.deb"]; s.Signed {
		t.Errorf("deb has no line, so it is unsigned: %+v", s)
	}

	// The file changes after it was verified: the claim is refused, not kept.
	if err := os.WriteFile(filepath.Join(dir, "DataspaceOneAgent-x64.msi"), []byte("rebuilt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(dir, "0.1.7"); err == nil || !strings.Contains(err.Error(), "changed after it was verified") {
		t.Fatalf("err = %v", err)
	}
}

func TestBuildRefusesBadSignatures(t *testing.T) {
	base := map[string]string{"DataspaceOneAgent-x64.msi": "msi-bytes"}
	h := sum([]byte("msi-bytes"))
	for name, body := range map[string]string{
		"unknown scheme":  h + "  DataspaceOneAgent-x64.msi  sha1  trust me\n",
		"wrong kind":      h + "  DataspaceOneAgent-x64.msi  gpg  gpg --verify\n",
		"no verifier":     h + "  DataspaceOneAgent-x64.msi  authenticode\n",
		"not a hash":      "abc  DataspaceOneAgent-x64.msi  authenticode  signtool verify\n",
		"missing file":    h + "  DataspaceOneAgent-arm64.msi  authenticode  signtool verify\n",
		"listed twice":    h + "  DataspaceOneAgent-x64.msi  authenticode  a\n" + h + "  DataspaceOneAgent-x64.msi  authenticode  b\n",
		"notarized msi":   h + "  DataspaceOneAgent-x64.msi  developer-id+notarized  stapler\n",
		"absent repo sig": h + "  InRelease  gpg  gpg --verify\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := dist(t, base)
			writeSigs(t, dir, body)
			if _, err := Build(dir, "0.1.7"); err == nil {
				t.Fatal("Build accepted it")
			}
		})
	}
}

func TestBuildRepositories(t *testing.T) {
	packages := "Package: dssone-agent\nFilename: ./dssone-agent_0.1.7-1_amd64.deb\nSHA256: " + sum([]byte("deb")) + "\n\nPackage: other\nFilename: ./pool/x.deb\nSHA256: " + sum([]byte("x")) + "\n"
	inRelease := "-----BEGIN PGP SIGNED MESSAGE-----\nOrigin: DSS ONE\nSHA256:\n " + sum([]byte(packages)) + " 120 Packages\n-----BEGIN PGP SIGNATURE-----\n"
	dir := dist(t, map[string]string{
		"dssone-agent_0.1.7-1_amd64.deb":  "deb",
		"dssone-agent_0.1.7-1_arm64.deb":  "deb-not-listed",
		"dssone-agent-0.1.7-1.x86_64.rpm": "rpm",
		"Packages":                        packages,
		"Packages.gz":                     "pz",
		"Release":                         "r",
		"InRelease":                       inRelease,
		"Release.gpg":                     "rg",
		"dssone-archive-keyring.gpg":      "key",
		"RPM-GPG-KEY-dssone":              "rkey",
		"repodata/repomd.xml":             "md",
		"repodata/abc-primary.xml.gz":     "pr",
		"repodata/.hidden":                "x",
	})
	// Unsigned metadata: listed, unsigned, and no key offered.
	m, err := Build(dir, "0.1.7")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Repositories) != 2 {
		t.Fatalf("repos %+v", m.Repositories)
	}
	apt, yum := m.Repositories[0], m.Repositories[1]
	if apt.Kind != "apt" || apt.Signature.Signed || apt.Key != "" || len(apt.Files) != 5 {
		t.Errorf("apt %+v", apt)
	}
	if yum.Kind != "yum" || yum.Signature.Signed || yum.Key != "" || strings.Join(yum.Files, ",") != "repodata/abc-primary.xml.gz,repodata/repomd.xml" {
		t.Errorf("yum %+v", yum)
	}
	for _, inst := range m.Installers {
		if inst.Signature.Signed {
			t.Errorf("%s signed under unsigned metadata", inst.File)
		}
	}

	// Signed: InRelease and repomd.xml.asc verified.
	if err := os.WriteFile(filepath.Join(dir, "repodata", "repomd.xml.asc"), []byte("asc"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSigs(t, dir, sum([]byte(inRelease))+"  InRelease  gpg  gpgv --keyring dssone-archive-keyring.gpg InRelease\n"+
		sum([]byte("asc"))+"  repodata/repomd.xml.asc  gpg  gpg --verify repomd.xml.asc\n")
	m, err = Build(dir, "0.1.7")
	if err != nil {
		t.Fatal(err)
	}
	apt, yum = m.Repositories[0], m.Repositories[1]
	if !apt.Signature.Signed || apt.Key != "dssone-archive-keyring.gpg" {
		t.Errorf("apt %+v", apt)
	}
	if !yum.Signature.Signed || yum.Key != "RPM-GPG-KEY-dssone" {
		t.Errorf("yum %+v", yum)
	}
	got := map[string]Signature{}
	for _, inst := range m.Installers {
		got[inst.File] = inst.Signature
	}
	// The listed .deb is authenticated through the chain; the unlisted one
	// is not, and the rpm (no SIGNATURES line) is not either.
	if s := got["dssone-agent_0.1.7-1_amd64.deb"]; !s.Signed || s.Scheme != SchemeAptRepo {
		t.Errorf("listed deb %+v", s)
	}
	if got["dssone-agent_0.1.7-1_arm64.deb"].Signed || got["dssone-agent-0.1.7-1.x86_64.rpm"].Signed {
		t.Error("an unlisted deb or an unsigned rpm reads signed")
	}
	files := m.Files()
	for _, f := range []string{"InRelease", "repodata/repomd.xml.asc", "RPM-GPG-KEY-dssone", "dssone-agent_0.1.7-1_amd64.deb"} {
		if !files[f] {
			t.Errorf("Files() lacks %s", f)
		}
	}
	if files["repodata/.hidden"] {
		t.Error("Files() lists a hidden file")
	}

	// Load accepts the chain once SHA256SUMS covers the files.
	writeSums(t, dir, []string{"dssone-agent_0.1.7-1_amd64.deb", "dssone-agent_0.1.7-1_arm64.deb", "dssone-agent-0.1.7-1.x86_64.rpm"})
	if err := Write(dir, m); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err != nil {
		t.Fatal(err)
	}

	// An InRelease that does not list this Packages breaks the chain: refused.
	if err := os.WriteFile(filepath.Join(dir, "Packages"), []byte(packages+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(dir, "0.1.7"); err == nil {
		t.Fatal("Build accepted a Packages file the signed InRelease does not list")
	}
}

// A .deb cannot be described as repository-signed without the repository.
func TestLoadRefusesAptRepoClaimWithoutSignedRepo(t *testing.T) {
	dir := dist(t, map[string]string{"dssone-agent_0.1.7-1_amd64.deb": "deb"})
	m := Manifest{Schema: 1, Version: "0.1.7", Installers: []Installer{{
		File: "dssone-agent_0.1.7-1_amd64.deb", Kind: "deb", OS: "linux", Arch: "amd64", Version: "0.1.7",
		Size: 3, SHA256: sum([]byte("deb")),
		Signature: Signature{Signed: true, Scheme: SchemeAptRepo, VerifiedBy: "gpgv"},
	}}}
	b, _ := json.Marshal(m)
	_ = os.WriteFile(filepath.Join(dir, ManifestName), b, 0o644)
	if _, err := Load(dir); err == nil {
		t.Fatal("Load accepted a repository-signed .deb with no signed repository")
	}
}

// SIGNATURES cannot claim the derived apt-repository scheme itself.
func TestSignaturesCannotClaimAptRepo(t *testing.T) {
	dir := dist(t, map[string]string{"dssone-agent_0.1.7-1_amd64.deb": "deb"})
	writeSigs(t, dir, sum([]byte("deb"))+"  dssone-agent_0.1.7-1_amd64.deb  apt-repository  trust me\n")
	if _, err := Build(dir, "0.1.7"); err == nil {
		t.Fatal("Build accepted apt-repository from SIGNATURES")
	}
}

// Load accepts what Build wrote, once SHA256SUMS covers it.
func TestLoadRoundTrip(t *testing.T) {
	dir := dist(t, map[string]string{
		"DataspaceOneAgent-x64.msi":      "msi-bytes",
		"dssone-agent_0.1.7-1_amd64.deb": "deb",
	})
	m, err := Build(dir, "0.1.7")
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, m); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Installers) != 2 || got.Version != "0.1.7" {
		t.Fatalf("%+v", got)
	}
}

func TestLoadNoManifest(t *testing.T) {
	m, err := Load(t.TempDir())
	if err != nil || m != nil {
		t.Fatalf("m=%v err=%v", m, err)
	}
	if len(m.Files()) != 0 {
		t.Fatal("nil manifest lists files")
	}
}

// Every way a manifest could describe something other than the files beside
// it fails the load.
func TestLoadRefusesUntrueManifests(t *testing.T) {
	good := func() Manifest {
		return Manifest{Schema: 1, Version: "0.1.7", Installers: []Installer{{
			File: "DataspaceOneAgent-x64.msi", Kind: "msi", OS: "windows", Arch: "amd64",
			Version: "0.1.7", Size: 9, SHA256: sum([]byte("msi-bytes")),
		}}}
	}
	cases := map[string]func(m *Manifest){
		"schema":        func(m *Manifest) { m.Schema = 2 },
		"wrong size":    func(m *Manifest) { m.Installers[0].Size = 10 },
		"wrong hash":    func(m *Manifest) { m.Installers[0].SHA256 = sum([]byte("other")) },
		"not installer": func(m *Manifest) { m.Installers[0].File = "SHA256SUMS" },
		"traversal":     func(m *Manifest) { m.Installers[0].File = "../DataspaceOneAgent-x64.msi" },
		"wrong os":      func(m *Manifest) { m.Installers[0].OS = "linux" },
		"missing file": func(m *Manifest) {
			m.Installers[0].File = "DataspaceOneAgent-arm64.msi"
			m.Installers[0].Arch = "arm64"
		},
		"signed no scheme": func(m *Manifest) { m.Installers[0].Signature = Signature{Signed: true} },
		"signed no check":  func(m *Manifest) { m.Installers[0].Signature = Signature{Signed: true, Scheme: SchemeAuthenticode} },
		"wrong scheme": func(m *Manifest) {
			m.Installers[0].Signature = Signature{Signed: true, Scheme: SchemeGPG, VerifiedBy: "x"}
		},
		"unsigned+detail": func(m *Manifest) { m.Installers[0].Signature = Signature{Scheme: SchemeAuthenticode} },
		"notarized msi": func(m *Manifest) {
			m.Installers[0].Signature = Signature{Signed: true, Scheme: SchemeAuthenticode, Notarized: true, VerifiedBy: "x"}
		},
		"duplicate":    func(m *Manifest) { m.Installers = append(m.Installers, m.Installers[0]) },
		"repo kind":    func(m *Manifest) { m.Repositories = []Repository{{Kind: "apk"}} },
		"repo outside": func(m *Manifest) { m.Repositories = []Repository{{Kind: "apt", Files: []string{"../etc/passwd"}}} },
		"repo missing": func(m *Manifest) { m.Repositories = []Repository{{Kind: "apt", Files: []string{"InRelease"}}} },
		"repo signed by pe": func(m *Manifest) {
			m.Repositories = []Repository{{Kind: "apt", Signature: Signature{Signed: true, Scheme: SchemeAuthenticode, VerifiedBy: "x"}}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := dist(t, map[string]string{"DataspaceOneAgent-x64.msi": "msi-bytes"})
			m := good()
			mutate(&m)
			b, _ := json.Marshal(m)
			if err := os.WriteFile(filepath.Join(dir, ManifestName), b, 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(dir); err == nil {
				t.Fatal("Load accepted it")
			}
		})
	}

	t.Run("not in SHA256SUMS", func(t *testing.T) {
		dir := dist(t, map[string]string{"DataspaceOneAgent-x64.msi": "msi-bytes"})
		writeSums(t, dir, nil)
		m := good()
		b, _ := json.Marshal(m)
		_ = os.WriteFile(filepath.Join(dir, ManifestName), b, 0o644)
		if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), SumsName) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("unknown field", func(t *testing.T) {
		dir := dist(t, map[string]string{"DataspaceOneAgent-x64.msi": "msi-bytes"})
		_ = os.WriteFile(filepath.Join(dir, ManifestName), []byte(`{"schema":1,"installers":[],"trusted":true}`), 0o644)
		if _, err := Load(dir); err == nil {
			t.Fatal("Load accepted an unknown field")
		}
	})
}
