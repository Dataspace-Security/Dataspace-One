package containers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

const dpkgStatus = `Package: openssl
Status: install ok installed
Architecture: amd64
Source: openssl (3.0.11-1~deb12u2)
Version: 3.0.11-1~deb12u2

Package: removed-thing
Status: deinstall ok config-files
Version: 1.0

Package: bash
Status: install ok installed
Version: 5.2.15-2+b2
`

func TestScanReadsPackagesThroughLayersWithWhiteouts(t *testing.T) {
	f := newFakeRegistry(t)
	digest := f.pushImage(t, "team/app", "1.0", "2026-01-01T00:00:00Z",
		map[string]string{"etc/os-release": "ID=debian\nVERSION_ID=\"12\"\n", "var/lib/dpkg/status": dpkgStatus,
			"lib/apk/db/installed": "P:musl\nV:1.2.4-r2\n"},
		// The second layer deletes the apk database and adds a distroless entry.
		map[string]string{"lib/apk/db/.wh.installed": "", "./var/lib/dpkg/status.d/tzdata": "Package: tzdata\nVersion: 2024a-0+deb12u1\n"},
	)
	c := f.client()
	img, err := c.Resolve(context.Background(), "team/app", "1.0")
	if err != nil {
		t.Fatal(err)
	}
	if img.Digest != digest || img.PlatformDigest == digest || img.Platform != "linux/amd64" || img.Created == nil ||
		img.BaseName != "docker.io/library/debian:12" {
		t.Fatalf("image = %+v", img)
	}
	inv, err := c.ScanPackages(context.Background(), img)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range inv.Packages {
		names = append(names, p.Ecosystem+":"+p.Name+"@"+p.Version)
	}
	want := "deb:bash@5.2.15-2+b2 deb:openssl@3.0.11-1~deb12u2 deb:tzdata@2024a-0+deb12u1"
	if strings.Join(names, " ") != want || inv.OS.ID != "debian" || inv.OS.VersionID != "12" {
		t.Fatalf("packages = %v os=%+v", names, inv.OS)
	}
	tags, err := c.Tags(context.Background(), "team/app", 100)
	if err != nil || len(tags) != 0 {
		t.Fatalf("tags %v %v", tags, err)
	}
}

func TestATamperedLayerFailsTheScan(t *testing.T) {
	f := newFakeRegistry(t)
	f.pushImage(t, "team/app", "1.0", "2026-01-01T00:00:00Z", map[string]string{"var/lib/dpkg/status": dpkgStatus})
	c := f.client()
	img, err := c.Resolve(context.Background(), "team/app", "1.0")
	if err != nil {
		t.Fatal(err)
	}
	d := img.Layers[0].Digest
	f.blobs[d] = tarGz(t, map[string]string{"var/lib/dpkg/status": "Package: evil\nVersion: 1\n"})
	if _, err := c.ScanPackages(context.Background(), img); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("tampered layer: %v", err)
	}
}

func TestRegistryNamesAreCheckedBeforeARequest(t *testing.T) {
	c := &Client{Base: "https://example.invalid"}
	for _, bad := range []string{"../etc", "UPPER/case", "a//b", ""} {
		if _, _, _, err := c.Manifest(context.Background(), bad, "latest"); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if _, _, _, err := c.Manifest(context.Background(), "ok/repo", "../../x"); err == nil {
		t.Fatal("bad tag accepted")
	}
	for _, bad := range []string{"http://x", "https://x/path", "https://u:p@x", "https://x?q=1"} {
		if _, err := CheckBase(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestParseAPKAndRPMHeader(t *testing.T) {
	apk := ParseAPKInstalled([]byte("C:Q1abc\nP:busybox\nV:1.36.1-r2\nA:x86_64\no:busybox\n\nP:musl\nV:1.2.4-r2\n"))
	if len(apk) != 2 || apk[0].Name != "busybox" || apk[0].Version != "1.36.1-r2" || apk[1].Ecosystem != EcoAPK {
		t.Fatalf("apk = %+v", apk)
	}
	p, err := ParseRPMHeader(rpmHeader("openssl-libs", "3.0.7", "27.el9", 1))
	if err != nil || p.Version != "1:3.0.7-27.el9" || p.Name != "openssl-libs" {
		t.Fatalf("rpm = %+v %v", p, err)
	}
	if _, err := ParseRPMHeader([]byte{0, 0, 0, 9, 0, 0, 0, 9}); err == nil {
		t.Fatal("truncated header accepted")
	}
}

func TestRPMSqliteDatabaseIsRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rpmdb.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`create table Packages (hnum integer primary key autoincrement, blob blob not null)`); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{rpmHeader("bash", "5.1.8", "9.el9", 0), rpmHeader("gpg-pubkey", "fd431d51", "4ae0493b", 0)} {
		if _, err := db.Exec(`insert into Packages (blob) values (?)`, b); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	data, _ := os.ReadFile(path)
	pkgs, err := ParseRPMSqlite(data)
	if err != nil || len(pkgs) != 1 || pkgs[0].Name != "bash" || pkgs[0].Version != "5.1.8-9.el9" {
		t.Fatalf("rpm sqlite = %+v %v", pkgs, err)
	}
}

// rpmHeader builds a header blob with name, version, release and epoch.
func rpmHeader(name, version, release string, epoch int32) []byte {
	var data []byte
	type ent struct{ tag, typ, off, cnt uint32 }
	var ents []ent
	addStr := func(tag uint32, s string) {
		ents = append(ents, ent{tag, rpmTypeString, uint32(len(data)), 1})
		data = append(data, append([]byte(s), 0)...)
	}
	addStr(rpmTagName, name)
	addStr(rpmTagVersion, version)
	addStr(rpmTagRelease, release)
	for len(data)%4 != 0 {
		data = append(data, 0)
	}
	if epoch > 0 {
		ents = append(ents, ent{rpmTagEpoch, rpmTypeInt32, uint32(len(data)), 1})
		data = binary.BigEndian.AppendUint32(data, uint32(epoch))
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(ents)))
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
	for _, e := range ents {
		out = binary.BigEndian.AppendUint32(out, e.tag)
		out = binary.BigEndian.AppendUint32(out, e.typ)
		out = binary.BigEndian.AppendUint32(out, e.off)
		out = binary.BigEndian.AppendUint32(out, e.cnt)
	}
	return append(out, data...)
}

func TestMatchUsesExactVersionsAndScores(t *testing.T) {
	pkgs := []Package{
		{Ecosystem: EcoDeb, Name: "libssl3", Version: "3.0.11-1~deb12u2", Source: "openssl"},
		{Ecosystem: EcoDeb, Name: "bash", Version: "5.2.15-2+b2"},
	}
	intel := Intel{
		Records: []protocol.VulnRecord{
			{Product: "openssl", Version: "3.0.11-1~deb12u2", CVE: "CVE-2024-0001", Title: "a"},
			{Product: "deb:bash", Version: "5.2.15-2+b2", CVE: "CVE-2024-0002"},
			{Product: "bash", Version: "5.2.15-1", CVE: "CVE-2024-0003"}, // other version
		},
		CVSS: map[string]float64{"CVE-2024-0001": 9.8},
		KEV:  map[string]bool{"CVE-2024-0002": true},
	}
	got := Match(pkgs, intel)
	if len(got) != 2 || got[0].CVE != "CVE-2024-0002" || !got[0].KEV || got[1].Severity != "critical" {
		t.Fatalf("findings = %+v", got)
	}
	s := Summarize(got)
	if s.Critical != 1 || s.Unknown != 1 || s.KEV != 1 || s.Worst != "critical" {
		t.Fatalf("summary = %+v", s)
	}
}

func TestCycloneDXRoundTripsThroughTheParser(t *testing.T) {
	inv := Inventory{OS: OSRelease{ID: "alpine", VersionID: "3.19"}, Packages: []Package{
		{Ecosystem: EcoAPK, Name: "musl", Version: "1.2.4-r2", Arch: "x86_64"}}}
	b, err := CycloneDX("ghcr.io/team/app", "sha256:"+strings.Repeat("a", 64), inv, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"purl": "pkg:apk/alpine/musl@1.2.4-r2?arch=x86_64&distro=alpine-3.19"`) {
		t.Fatalf("sbom = %s", b)
	}
	again, _ := CycloneDX("ghcr.io/team/app", "sha256:"+strings.Repeat("a", 64), inv, time.Unix(0, 0))
	if string(again) != string(b) {
		t.Fatal("SBOM is not deterministic")
	}
	got, err := ParseSBOM(b)
	if err != nil || got.Format != FormatCycloneDX || len(got.Packages) != 1 || got.Packages[0].Ecosystem != EcoAPK ||
		got.Packages[0].Name != "musl" || got.Subject != "ghcr.io/team/app" {
		t.Fatalf("parsed = %+v %v", got, err)
	}
}

func TestSPDXIsIngested(t *testing.T) {
	doc := `{"spdxVersion":"SPDX-2.3","name":"app","packages":[
		{"SPDXID":"SPDXRef-1","name":"zlib","versionInfo":"1.2.13.dfsg-1","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:deb/debian/zlib1g@1.2.13.dfsg-1"}]},
		{"SPDXID":"SPDXRef-2","name":"lodash","versionInfo":"4.17.20"},
		{"SPDXID":"SPDXRef-3","name":"","versionInfo":"1"}]}`
	got, err := ParseSBOM([]byte(doc))
	if err != nil || got.Format != FormatSPDX || len(got.Packages) != 2 {
		t.Fatalf("spdx = %+v %v", got, err)
	}
	if got.Packages[0].Ecosystem != EcoDeb || got.Packages[1].Ecosystem != EcoOther {
		t.Fatalf("ecosystems = %+v", got.Packages)
	}
	if _, err := ParseSBOM([]byte(`{"hello":1}`)); err == nil {
		t.Fatal("unknown document accepted")
	}
}

func TestCosignKeyBasedSignatureVerifies(t *testing.T) {
	f := newFakeRegistry(t)
	digest := f.pushImage(t, "team/app", "1.0", "2026-01-01T00:00:00Z", map[string]string{"var/lib/dpkg/status": dpkgStatus})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	c := f.client()
	ctx := context.Background()

	if r := c.VerifySignature(ctx, "team/app", digest, []string{pubPEM}); r.State != SigUnsigned {
		t.Fatalf("before signing: %+v", r)
	}
	sign := func(forDigest string, k *ecdsa.PrivateKey) {
		payload, _ := json.Marshal(map[string]any{"critical": map[string]any{
			"identity": map[string]string{"docker-reference": "x/team/app"},
			"image":    map[string]string{"docker-manifest-digest": forDigest},
			"type":     "cosign container image signature"}})
		sum := sha256.Sum256(payload)
		sig, _ := ecdsa.SignASN1(rand.Reader, k, sum[:])
		layer := f.blob(payload)
		layer.MediaType = cosignPayloadType
		layer.Annotations = map[string]string{cosignSigAnnotation: base64.StdEncoding.EncodeToString(sig)}
		cfg := f.blob([]byte(`{}`))
		f.manifest("team/app", SignatureTag(digest), MediaOCIManifest, map[string]any{"schemaVersion": 2,
			"mediaType": MediaOCIManifest, "config": cfg, "layers": []Descriptor{layer}})
	}
	// A signature over another digest, stored under this digest's tag.
	sign("sha256:"+strings.Repeat("b", 64), key)
	if r := c.VerifySignature(ctx, "team/app", digest, []string{pubPEM}); r.State != SigInvalid {
		t.Fatalf("copied signature: %+v", r)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sign(digest, other)
	if r := c.VerifySignature(ctx, "team/app", digest, []string{pubPEM}); r.State != SigInvalid {
		t.Fatalf("wrong key: %+v", r)
	}
	sign(digest, key)
	if r := c.VerifySignature(ctx, "team/app", digest, []string{pubPEM}); r.State != SigVerified || r.KeyID == "" {
		t.Fatalf("signed: %+v", r)
	}
}

func TestPolicyAndAdmissionReview(t *testing.T) {
	p := DefaultPolicy()
	p.Mode = ModeEnforce
	digest := "sha256:" + strings.Repeat("c", 64)
	lookup := func(ref, td string) ImageFacts {
		switch {
		case ref == "ghcr.io/team/good" && td == "1.0":
			return ImageFacts{Known: true, Scanned: true, Signature: SigVerified, Summary: Summary{High: 1, Worst: "high"}}
		case ref == "ghcr.io/team/bad" && td == digest:
			return ImageFacts{Known: true, Scanned: true, Signature: SigVerified, Summary: Summary{Critical: 1, Worst: "critical"}}
		}
		return ImageFacts{}
	}
	review := func(ns, kind, object string) AdmissionReview {
		body := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"u-1","kind":{"kind":"` + kind +
			`"},"namespace":"` + ns + `","operation":"CREATE","object":` + object + `}}`
		out, err := p.Review([]byte(body), lookup)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	good := `{"spec":{"containers":[{"image":"ghcr.io/team/good:1.0"}]}}`
	if r := review("prod", "Pod", good); !r.Response.Allowed || r.Response.UID != "u-1" {
		t.Fatalf("good = %+v", r.Response)
	}
	bad := `{"spec":{"template":{"spec":{"containers":[{"image":"ghcr.io/team/good:1.0"}],"initContainers":[{"image":"ghcr.io/team/bad@` + digest + `"}]}}}}`
	r := review("prod", "Deployment", bad)
	if r.Response.Allowed || r.Response.Status.Code != 403 || !strings.Contains(r.Response.Status.Message, "critical") {
		t.Fatalf("bad = %+v", r.Response)
	}
	if r := review("prod", "Pod", `{"spec":{"containers":[{"image":"nginx"}]}}`); r.Response.Allowed ||
		!strings.Contains(r.Response.Status.Message, "not been scanned") {
		t.Fatalf("unscanned = %+v", r.Response)
	}
	if r := review("kube-system", "Pod", `{"spec":{"containers":[{"image":"nginx"}]}}`); !r.Response.Allowed {
		t.Fatal("exempt namespace refused")
	}
	p.Mode = ModeAudit
	if r := review("prod", "Deployment", bad); !r.Response.Allowed || len(r.Response.Warnings) != 1 {
		t.Fatalf("audit = %+v", r.Response)
	}
	if _, err := p.Review([]byte(`{"kind":"AdmissionReview"}`), lookup); err == nil {
		t.Fatal("review without a request accepted")
	}
}

func TestSplitRefNormalisesDockerHub(t *testing.T) {
	cases := map[string][2]string{
		"nginx":                             {"docker.io/library/nginx", "latest"},
		"bitnami/redis:7":                   {"docker.io/bitnami/redis", "7"},
		"ghcr.io/team/app:1.0":              {"ghcr.io/team/app", "1.0"},
		"localhost:5000/app":                {"localhost:5000/app", "latest"},
		"reg.example:443/a/b@sha256:abc":    {"reg.example:443/a/b", "sha256:abc"},
		"index.docker.io/library/busybox:1": {"docker.io/library/busybox", "1"},
	}
	for in, want := range cases {
		r, td := SplitRef(in)
		if r != want[0] || td != want[1] {
			t.Errorf("%s -> %s %s", in, r, td)
		}
	}
}

func TestRecommendASameBaseNewerTagWithFewerFindings(t *testing.T) {
	t1 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	t2 := t1.AddDate(0, 3, 0)
	images := []InventoryImage{
		{Ref: "ghcr.io/team/app", Digest: "sha256:app", Tags: []string{"1.0"}, Created: &t2, BaseName: "docker.io/library/debian:12.1",
			Summary: Summary{High: 3}, Scanned: true},
		{Ref: "docker.io/library/debian", Digest: "sha256:old", Tags: []string{"12.1"}, Created: &t1, Summary: Summary{High: 3}, Scanned: true},
		{Ref: "docker.io/library/debian", Digest: "sha256:new", Tags: []string{"latest", "12.8"}, Created: &t2, Summary: Summary{High: 1}, Scanned: true},
	}
	got := Recommend(images)
	if len(got) < 1 || got[0].Suggest != "docker.io/library/debian:12.8" || got[0].Fewer != 2 || got[0].Current != "docker.io/library/debian:12.1" {
		t.Fatalf("recommendations = %+v", got)
	}
}

func TestRemediationOpensAndResolvesOnlyOnAFixedDigest(t *testing.T) {
	scans := map[string]map[string]bool{
		"sha256:v1": {"CVE-1": true},
		"sha256:v2": {},
	}
	find := func(_, d string) (map[string]bool, bool) { c, ok := scans[d]; return c, ok }
	ch := TrackRemediation([]Running{{"r/app", "sha256:v1"}}, nil, find)
	if len(ch.Open) != 1 || ch.Open[0].CVE != "CVE-1" {
		t.Fatalf("open = %+v", ch)
	}
	open := ch.Open
	// The image stopped running: still open.
	if ch := TrackRemediation(nil, open, find); len(ch.Resolved) != 0 {
		t.Fatal("resolved without a fixed digest")
	}
	// Both digests running: the old one still has it.
	if ch := TrackRemediation([]Running{{"r/app", "sha256:v1"}, {"r/app", "sha256:v2"}}, open, find); len(ch.Resolved) != 0 {
		t.Fatal("resolved while the vulnerable digest still runs")
	}
	ch = TrackRemediation([]Running{{"r/app", "sha256:v2"}}, open, find)
	if ch.Resolved[[2]string{"r/app", "CVE-1"}] != "sha256:v2" {
		t.Fatalf("resolved = %+v", ch.Resolved)
	}
}
