package patch

import (
	"context"
	"testing"
)

func TestParseCVEScoresRejectsAnEmptyFile(t *testing.T) {
	if _, _, _, err := ParseCVEScores(nil); err == nil {
		t.Fatal("empty file was accepted")
	}
}

func TestParseCVEScoresSkipsAScoreOutsideItsRange(t *testing.T) {
	raw := []byte(`{"source":"file","scores":[
		{"cve":"CVE-2026-1000","cvss":11},
		{"cve":"CVE-2026-1001","cvss":7.8,"epss":0.4}
	]}`)
	_, got, skipped, err := ParseCVEScores(raw)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 1 || len(got) != 1 || got[0].CVE != "CVE-2026-1001" || got[0].CVSS != 7.8 {
		t.Fatalf("skipped %d scores %+v", skipped, got)
	}
}

func TestImportedScoreShowsOnThePackage(t *testing.T) {
	f := newLive(t)
	f.pkg(t, "score-1", "KB9", "critical", "approved", liveNow)
	if _, err := f.s.SetPackageMeta(context.Background(), f.tenant, "user:ops@example.test", "score-1", PackageMeta{
		CVEs: []string{"CVE-2026-1000"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.ImportCVEScores(context.Background(), f.tenant, "user:ops@example.test", []byte(
		`{"source":"file","scores":[{"cve":"CVE-2026-1000","cvss":7.8,"cvss_version":"3.1","epss":0.4,"epss_percentile":0.91}]}`,
	)); err != nil {
		t.Fatal(err)
	}
	st, err := f.s.PatchState(context.Background(), f.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, u := range st.Updates {
		if u.PackageID != "score-1" {
			continue
		}
		found = true
		if u.CVSS == nil || *u.CVSS != 7.8 || u.EPSS == nil || *u.EPSS != 0.4 {
			t.Fatalf("score on the row = cvss %v epss %v", u.CVSS, u.EPSS)
		}
	}
	if !found {
		t.Fatal("package was not on the patch list")
	}
}

func TestBestScoreDeterministicTieBreak(t *testing.T) {
	scores := map[string]CVEScore{
		"CVE-2026-0002": {CVE: "CVE-2026-0002", CVSS: 9.0, HasCVSS: true, EPSS: 0.5, HasEPSS: true},
		"CVE-2026-0001": {CVE: "CVE-2026-0001", CVSS: 9.0, HasCVSS: true, EPSS: 0.5, HasEPSS: true},
	}
	a, okA := bestScore([]string{"CVE-2026-0002", "CVE-2026-0001"}, scores)
	b, okB := bestScore([]string{"CVE-2026-0001", "CVE-2026-0002"}, scores)
	if !okA || !okB || a.CVE != "CVE-2026-0001" || b.CVE != "CVE-2026-0001" {
		t.Fatalf("bestScore tie-break not deterministic: %+v vs %+v", a, b)
	}
}
