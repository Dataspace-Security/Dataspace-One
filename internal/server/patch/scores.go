package patch

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CVEScore is one imported CVSS or EPSS figure. A field is present only when
// the file named it. The control plane does not fetch NVD or FIRST.
type CVEScore struct {
	CVE            string
	CVSS           float64
	CVSSVersion    string
	EPSS           float64
	EPSSPercentile float64
	HasCVSS        bool
	HasEPSS        bool
	HasPercentile  bool
}

// ScoreImport is the result of posting a score file.
type ScoreImport struct {
	Entries int       `json:"entries"`
	Skipped int       `json:"skipped,omitempty"`
	Source  string    `json:"source,omitempty"`
	At      time.Time `json:"imported_at"`
}

// MaxScoreBytes caps one score file.
const MaxScoreBytes = 8 << 20

const maxScoreEntries = 20000

type scoreFile struct {
	Source string       `json:"source"`
	Scores []scoreEntry `json:"scores"`
}

type scoreEntry struct {
	CVE            string   `json:"cve"`
	CVSS           *float64 `json:"cvss"`
	CVSSVersion    string   `json:"cvss_version"`
	EPSS           *float64 `json:"epss"`
	EPSSPercentile *float64 `json:"epss_percentile"`
}

// ParseCVEScores checks a score file. It does not write. A score outside
// 0–10 (CVSS) or 0–1 (EPSS) is skipped, as is a line that is not a CVE id
// or that names neither figure.
func ParseCVEScores(raw []byte) (scoreFile, []CVEScore, int, error) {
	if len(raw) == 0 {
		return scoreFile{}, nil, 0, errf(ErrInvalid, "the score file is empty")
	}
	if len(raw) > MaxScoreBytes {
		return scoreFile{}, nil, 0, errf(ErrInvalid, "the score file is larger than %d bytes", MaxScoreBytes)
	}
	var f scoreFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return scoreFile{}, nil, 0, errf(ErrInvalid, "not a score file: %v", err)
	}
	if len(f.Scores) > maxScoreEntries {
		return scoreFile{}, nil, 0, errf(ErrInvalid, "the score file has more than %d entries", maxScoreEntries)
	}
	seen := map[string]bool{}
	var out []CVEScore
	skipped := 0
	for _, e := range f.Scores {
		cve, ok := NormalizeCVE(e.CVE)
		if !ok || seen[cve] {
			skipped++
			continue
		}
		sc := CVEScore{CVE: cve, CVSSVersion: clip(e.CVSSVersion, 16)}
		if e.CVSS != nil {
			if *e.CVSS < 0 || *e.CVSS > 10 {
				skipped++
				continue
			}
			sc.CVSS, sc.HasCVSS = *e.CVSS, true
		}
		if e.EPSS != nil {
			if *e.EPSS < 0 || *e.EPSS > 1 {
				skipped++
				continue
			}
			sc.EPSS, sc.HasEPSS = *e.EPSS, true
		}
		if e.EPSSPercentile != nil {
			if *e.EPSSPercentile < 0 || *e.EPSSPercentile > 1 {
				skipped++
				continue
			}
			sc.EPSSPercentile, sc.HasPercentile = *e.EPSSPercentile, true
		}
		if !sc.HasCVSS && !sc.HasEPSS {
			skipped++
			continue
		}
		seen[cve] = true
		out = append(out, sc)
	}
	if len(out) == 0 {
		return scoreFile{}, nil, skipped, errf(ErrInvalid, "the file has no CVE with a CVSS or EPSS score")
	}
	return f, out, skipped, nil
}

// ImportCVEScores upserts the scores in raw. A CVE absent from the file keeps
// the score it already had.
func (s *Service) ImportCVEScores(ctx context.Context, tenantID uuid.UUID, actor string, raw []byte) (ScoreImport, error) {
	f, scores, skipped, err := ParseCVEScores(raw)
	if err != nil {
		return ScoreImport{}, err
	}
	imp := ScoreImport{
		Entries: len(scores), Skipped: skipped, Source: clip(f.Source, 64), At: s.now().UTC(),
	}
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		for _, sc := range scores {
			var cvss, epss, pct any
			if sc.HasCVSS {
				cvss = sc.CVSS
			}
			if sc.HasEPSS {
				epss = sc.EPSS
			}
			if sc.HasPercentile {
				pct = sc.EPSSPercentile
			}
			if _, err := tx.Exec(ctx, `
				insert into patch_cve_scores
					(tenant_id, cve_id, cvss_score, cvss_version, epss, epss_percentile, source, scored_at)
				values ($1,$2,$3,$4,$5,$6,$7,$8)
				on conflict (tenant_id, cve_id) do update set
					cvss_score = coalesce(excluded.cvss_score, patch_cve_scores.cvss_score),
					cvss_version = case when excluded.cvss_score is null then patch_cve_scores.cvss_version else excluded.cvss_version end,
					epss = coalesce(excluded.epss, patch_cve_scores.epss),
					epss_percentile = case when excluded.epss is null then patch_cve_scores.epss_percentile else excluded.epss_percentile end,
					source = excluded.source,
					scored_at = excluded.scored_at`,
				tenantID, sc.CVE, cvss, sc.CVSSVersion, epss, pct, imp.Source, imp.At); err != nil {
				return err
			}
		}
		return s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "patch.cve_scores_imported", ObjectType: "cve_scores", ObjectID: "scores",
			Details: map[string]any{"entries": imp.Entries, "skipped": skipped, "source": imp.Source}})
	})
	if err != nil {
		return ScoreImport{}, err
	}
	return imp, nil
}

// cveScores returns imported scores for the named CVEs.
func cveScores(ctx context.Context, tx pgx.Tx, cves []string) (map[string]CVEScore, error) {
	out := map[string]CVEScore{}
	if len(cves) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `
		select cve_id, cvss_score, cvss_version, epss, epss_percentile
		from patch_cve_scores where cve_id = any($1)`, cves)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sc CVEScore
		var cvss, epss, pct *float64
		if err := rows.Scan(&sc.CVE, &cvss, &sc.CVSSVersion, &epss, &pct); err != nil {
			return nil, err
		}
		if cvss != nil {
			sc.CVSS, sc.HasCVSS = *cvss, true
		}
		if epss != nil {
			sc.EPSS, sc.HasEPSS = *epss, true
		}
		if pct != nil {
			sc.EPSSPercentile, sc.HasPercentile = *pct, true
		}
		out[sc.CVE] = sc
	}
	return out, rows.Err()
}

// bestScore picks the highest CVSS among a package's CVEs, and if none has a
// CVSS, the highest EPSS. The two figures on the row come from that one CVE.
func bestScore(cves []string, scores map[string]CVEScore) (CVEScore, bool) {
	var best CVEScore
	ok := false
	for _, c := range cves {
		sc, found := scores[c]
		if !found {
			continue
		}
		if !ok || scoreBeats(sc, best) {
			best, ok = sc, true
		}
	}
	return best, ok
}

func scoreBeats(a, b CVEScore) bool {
	if a.HasCVSS && b.HasCVSS && a.CVSS != b.CVSS {
		return a.CVSS > b.CVSS
	}
	if a.HasCVSS != b.HasCVSS {
		return a.HasCVSS
	}
	if a.HasEPSS && b.HasEPSS && a.EPSS != b.EPSS {
		return a.EPSS > b.EPSS
	}
	if a.HasEPSS != b.HasEPSS {
		return a.HasEPSS
	}
	return a.CVE < b.CVE
}
