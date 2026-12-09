package main

import (
	"reflect"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

func TestLaunchDoesNotSwallowTheFileName(t *testing.T) {
	got := reorderFlags([]string{"-launch", "/home/p/report.pdf.dssenc"})
	want := []string{"-launch", "/home/p/report.pdf.dssenc"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	got = reorderFlags([]string{"a.dssenc", "-o", "out.pdf", "-launch"})
	want = []string{"-o", "out.pdf", "-launch", "a.dssenc"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestLegacyDataDirArgumentsAreRewritten(t *testing.T) {
	legacy := config.LegacySystemDataDir()
	got := canonicalDataDirArgs([]string{"dssone-agent", "run", "-data-dir", legacy, "-x", "--data-dir=" + legacy, "-data-dir=/srv/a"})
	want := []string{"dssone-agent", "run", "-data-dir", config.SystemDataDir(), "-x", "--data-dir=" + config.SystemDataDir(), "-data-dir=/srv/a"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestTheLinkWindowTakesALinkOrACode(t *testing.T) {
	code := "dsone1.aHR0cHM6Ly9vbmUuZXhhbXBsZS5jb206ODQ0M3xkc2RscF9lbnRfQUJDMTIz"
	for _, in := range []string{
		code,
		"  https://one.example.com/dl/" + code + "/DataspaceOneAgent-0.1.7.dmg \n",
	} {
		if got, err := linkCode(in); err != nil || got != code {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "https://example.com/hello", "dsone1.bm90LWEtdmFsaWQtY29kZS1hdC1hbGw"} {
		if _, err := linkCode(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
