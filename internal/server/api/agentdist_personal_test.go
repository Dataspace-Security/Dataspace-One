package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/enrolcode"
	"github.com/dataspace-security/dssone/internal/installtag"
)

// fakeDeb is a minimal gzip .deb: debian-binary, control and data members.
func fakeDeb(t *testing.T) string {
	t.Helper()
	tgz := func(name, body string) []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		tw := tar.NewWriter(zw)
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
		tw.Close()
		zw.Close()
		return b.Bytes()
	}
	var out bytes.Buffer
	out.WriteString("!<arch>\n")
	for _, m := range []struct {
		name string
		body []byte
	}{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", tgz("./control", "Package: dssone-agent\n")}, {"data.tar.gz", tgz("./usr/bin/dssone-agent", "bin")}} {
		fmt.Fprintf(&out, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", m.name, "0", "0", "0", "100644", len(m.body))
		out.Write(m.body)
		if len(m.body)%2 == 1 {
			out.WriteByte('\n')
		}
	}
	return out.String()
}

// debFiles lists a .deb's data member as "name=content" lines.
func debFiles(t *testing.T, deb []byte) string {
	t.Helper()
	i := bytes.Index(deb, []byte("data.tar.gz"))
	if i < 0 {
		t.Fatal("no data member")
	}
	size, _ := strconv.Atoi(strings.TrimSpace(string(deb[i+48 : i+58])))
	zr, err := gzip.NewReader(bytes.NewReader(deb[i+60 : i+60+size]))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	var b strings.Builder
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		body, _ := io.ReadAll(tr)
		fmt.Fprintf(&b, "%s=%s\n", h.Name, strings.TrimSpace(string(body)))
	}
	return b.String()
}

// fakeSetup is a PE header the stamper accepts.
func fakeSetup() string {
	b := make([]byte, 512)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[0x3c:], 0x80)
	copy(b[0x80:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[0x80+24:], 0x20b)
	return string(b)
}

// A person downloads a personalised installer: the Windows setup carries the
// code inside it, the others carry it in their names; anything not a code or
// not a listed installer is not found.
func TestPersonalDownloadsCarryTheEnrolmentCode(t *testing.T) {
	dir := installerDist(t, map[string]string{
		"dssone-agent-linux-amd64":        "bin",
		"DSSOneSetup-x64.exe":             fakeSetup(),
		"DataspaceOneAgent-0.1.7.dmg":     "dmg",
		"dssone-agent_0.1.7-1_amd64.deb":  fakeDeb(t),
		"dssone-agent-0.1.7-1.x86_64.rpm": "rpm",
	}, "")
	h := distServer(t, dir)
	code, err := enrolcode.Encode("https://one.example.com:8443", "dsdlp_ent_ABC123")
	if err != nil {
		t.Fatal(err)
	}

	// As built: the same bytes for every code, so the file has one reputation.
	rec := get(h, http.MethodGet, "/dl/"+code+"/DSSOneSetup-x64.exe")
	if rec.Code != http.StatusOK {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	if rec.Body.String() != fakeSetup() {
		t.Fatal("the setup was changed for this download")
	}
	if cd := rec.Header().Get("Content-Disposition"); installtag.CodeIn([]byte(cd)) != code || !strings.HasSuffix(cd, `.exe"`) {
		t.Fatalf("disposition %q", cd)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("a personalised download may be cached")
	}

	// Asked for, the code is stamped into it.
	rec = get(h, http.MethodGet, "/dl/"+code+"/DSSOneSetup-x64.exe?embed=1")
	if rec.Code != http.StatusOK {
		t.Fatalf("embedded setup: %d %s", rec.Code, rec.Body)
	}
	if got := installtag.Find(rec.Body.Bytes()); got != code {
		t.Fatalf("stamped %q", got)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="DSSOneSetup.exe"`) {
		t.Fatalf("disposition %q", cd)
	}

	rec = get(h, http.MethodGet, "/dl/"+code+"/dssone-agent_0.1.7-1_amd64.deb")
	if rec.Code != http.StatusOK || installtag.CodeIn([]byte(rec.Header().Get("Content-Disposition"))) != code {
		t.Fatalf("deb: %d %q %q", rec.Code, rec.Header().Get("Content-Disposition"), rec.Body.String())
	}
	if !strings.Contains(debFiles(t, rec.Body.Bytes()), "./usr/share/dssone-agent/enrolment-code="+code) {
		t.Fatal("the .deb does not carry the code inside it")
	}
	rec = get(h, http.MethodGet, "/dl/"+code+"/dssone-agent-0.1.7-1.x86_64.rpm")
	if rec.Code != http.StatusOK || rec.Body.String() != "rpm" || installtag.CodeIn([]byte(rec.Header().Get("Content-Disposition"))) != code {
		t.Fatalf("rpm: %d %q", rec.Code, rec.Header().Get("Content-Disposition"))
	}

	for _, p := range []string{
		"/dl/not-a-code/DSSOneSetup-x64.exe",
		"/dl/" + code + "/dssone-agent-linux-amd64", // a raw binary, not an installer
		"/dl/" + code + "/../SHA256SUMS",
		"/dl/" + code,
		"/dl/dsone1.bm90LWEtdmFsaWQtY29kZS1hdC1hbGw/DSSOneSetup-x64.exe", // code form, but not decodable
	} {
		// Not found, or (for a path with "..") the router's own redirect to
		// the cleaned path: never the file.
		if rec := get(h, http.MethodGet, p); rec.Code == http.StatusOK || rec.Body.String() == "deb" {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	if rec := get(h, http.MethodPost, "/dl/"+code+"/DSSOneSetup-x64.exe"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("post: %d", rec.Code)
	}
}
