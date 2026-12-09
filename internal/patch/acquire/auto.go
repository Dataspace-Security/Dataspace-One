package acquire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acqpolicy"
	"github.com/dataspace-security/dssone/internal/patch/acqrequest"
	"github.com/dataspace-security/dssone/internal/patch/acqstatus"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// AutoWindowsTarget describes one Windows product stream for RunAuto.
type AutoWindowsTarget struct {
	Product   string `json:"product"`
	Arch      string `json:"arch"`
	MinBuild  int    `json:"min_build,omitempty"`
	MaxBuild  int    `json:"max_build,omitempty"`
	Severity  string `json:"severity,omitempty"`
	KB        string `json:"kb,omitempty"`
	MSRCMonth string `json:"msrc_month,omitempty"`
}

// AutoAppTarget describes one winget application for RunAuto.
type AutoAppTarget struct {
	WingetID string `json:"winget_id"`
	Version  string `json:"version,omitempty"`
	Arch     string `json:"arch,omitempty"`
}

// AutoConfig configures one `dssonectl acquire auto` run (G-29).
type AutoConfig struct {
	Source         string              `json:"source"`
	OutDir         string              `json:"out_dir"`
	WorkDir        string              `json:"work_dir"`
	RequestsDir    string              `json:"requests_dir,omitempty"`
	DropDir        string              `json:"drop_dir,omitempty"`
	StateFile      string              `json:"state_file,omitempty"`
	LockFile       string              `json:"lock_file,omitempty"`
	SigningKeyPath string              `json:"signing_key_path,omitempty"`
	PolicyPubKeys  []string            `json:"policy_public_keys,omitempty"`
	MSRCMonth      string              `json:"msrc_month,omitempty"`
	Schedule       string              `json:"schedule,omitempty"`
	TimeLimit      time.Duration       `json:"time_limit,omitempty"`
	CleanAfterDays int                 `json:"clean_after_days,omitempty"`
	SkipSuperseded bool                `json:"skip_superseded,omitempty"`
	DryRun         bool                `json:"dry_run,omitempty"`
	Windows        []AutoWindowsTarget `json:"windows,omitempty"`
	Apps           []AutoAppTarget     `json:"apps,omitempty"`
	Now            func() time.Time    `json:"-"`
}

// AutoState records what the acquisition runner has already fetched/sent so a
// transient interruption skips completed items on retry.
type AutoState struct {
	SentPackages  map[string]string `json:"sent_packages"`
	LastPolicyVer int               `json:"last_policy_version,omitempty"`
	LastPolicySHA string            `json:"last_policy_sha256,omitempty"`
	LastEditedBy  string            `json:"last_edited_by,omitempty"`
	PolicyApplied string            `json:"policy_applied_at,omitempty"`
}

// RunAuto executes one unattended acquisition pass with advisory file lock,
// time budget, 14-day cleanup, record-then-retry state, superseded-CU filtering,
// dry-run support, and signed status report emission.
func RunAuto(ctx context.Context, cfg AutoConfig) (acqstatus.Report, error) {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	started := nowFn().UTC()
	source := strings.TrimSpace(cfg.Source)
	if source == "" {
		source = "acquire-auto"
	}
	host, _ := os.Hostname()
	report := acqstatus.Report{
		Version:   1,
		Source:    source,
		Host:      host,
		Schedule:  cfg.Schedule,
		StartedAt: started.Format(time.RFC3339),
		Outcome:   "ok",
		New:       []string{},
		Failures:  map[string]string{},
		Feeds:     []acqstatus.Feed{},
	}

	if cfg.TimeLimit > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.TimeLimit)
		defer cancel()
	}

	if cfg.LockFile != "" {
		unlock, err := acquireLockFile(cfg.LockFile)
		if err != nil {
			return report, err
		}
		defer unlock()
	}

	if cfg.WorkDir != "" {
		_ = os.MkdirAll(cfg.WorkDir, 0o750)
	}
	if cfg.OutDir != "" {
		_ = os.MkdirAll(cfg.OutDir, 0o750)
	}

	cleanDays := cfg.CleanAfterDays
	if cleanDays <= 0 {
		cleanDays = 14
	}
	if cfg.WorkDir != "" && !cfg.DryRun {
		cleanOldFiles(cfg.WorkDir, time.Duration(cleanDays)*24*time.Hour, nowFn())
	}

	state := loadAutoState(cfg.StateFile)
	if polFile, polErr := loadLatestPolicyFile(cfg.RequestsDir, cfg.PolicyPubKeys); polErr != nil {
		report.PolicyError = polErr.Error()
		report.Warnings = append(report.Warnings, polErr.Error())
		if state.LastPolicyVer > 0 {
			report.PolicyVersion = state.LastPolicyVer
			report.PolicySHA256 = state.LastPolicySHA
			report.PolicyEditedBy = state.LastEditedBy
			report.PolicyAppliedAt = state.PolicyApplied
		}
	} else if polFile != nil {
		state.LastPolicyVer = polFile.PolicyVersion
		state.LastPolicySHA = polFile.SHA256
		state.LastEditedBy = polFile.EditedBy
		if state.PolicyApplied == "" {
			state.PolicyApplied = nowFn().UTC().Format(time.RFC3339)
		}
		report.PolicyVersion = polFile.PolicyVersion
		report.PolicySHA256 = polFile.SHA256
		report.PolicyEditedBy = polFile.EditedBy
		report.PolicyAppliedAt = state.PolicyApplied
		if polFile.Signature != nil {
			report.PolicySignature = polFile.Signature.KeyID
		} else {
			report.PolicySignature = "unsigned"
		}
		for _, w := range polFile.Policy.Windows {
			if !w.Enabled {
				continue
			}
			cfg.Windows = append(cfg.Windows, AutoWindowsTarget{
				Product:  w.Product,
				Arch:     w.Arch,
				MinBuild: w.Build,
				Severity: w.Classification,
			})
		}
		for _, a := range polFile.Policy.Apps {
			if !a.Enabled {
				continue
			}
			cfg.Apps = append(cfg.Apps, AutoAppTarget{WingetID: a.ID})
		}
	}

	requests, reqItems := loadRequestsDir(cfg.RequestsDir)
	for _, r := range requests {
		for _, kb := range r.KBs {
			cfg.Windows = append(cfg.Windows, AutoWindowsTarget{
				Product:   kb.Product,
				Arch:      kb.Arch,
				KB:        kb.KB,
				MSRCMonth: cfg.MSRCMonth,
			})
		}
		for _, a := range r.Apps {
			arch := ""
			if len(a.Architectures) > 0 {
				arch = a.Architectures[0]
			}
			cfg.Apps = append(cfg.Apps, AutoAppTarget{
				WingetID: a.WingetID,
				Version:  a.Version,
				Arch:     arch,
			})
		}
	}

	specPath := ""
	if cfg.OutDir != "" {
		specPath = filepath.Join(cfg.OutDir, "spec.json")
	}

	seenKB := map[string]bool{}
	cat := NewCatalog()
	ms := NewMSRC()

	for _, wt := range cfg.Windows {
		if ctx.Err() != nil {
			report.Error = ctx.Err().Error()
			report.Outcome = "partial"
			break
		}
		name := strings.TrimSpace(wt.Product + " " + wt.Arch)
		if wt.KB != "" {
			kbUpper := strings.ToUpper(strings.TrimSpace(wt.KB))
			key := kbUpper + "-" + strings.ToLower(wt.Arch)
			if cfg.SkipSuperseded && seenKB[key] {
				report.Superseded = append(report.Superseded, key)
				continue
			}
			seenKB[key] = true
			if _, ok := state.SentPackages[key]; ok {
				report.Skipped++
				report.Feeds = append(report.Feeds, acqstatus.Feed{
					Type: "microsoft", Name: name, LatestVersion: kbUpper, Status: "up_to_date",
				})
				continue
			}
			if cfg.DryRun {
				report.New = append(report.New, key)
				report.Feeds = append(report.Feeds, acqstatus.Feed{
					Type: "microsoft", Name: name, LatestVersion: kbUpper, Status: "new", Detail: "dry-run",
				})
				continue
			}
			if cfg.OutDir == "" {
				report.Failures[key] = "out_dir is required to download KBs"
				continue
			}
			res, err := FetchKB(ctx, cat, ms, FetchKBOptions{
				KB:        kbUpper,
				Product:   wt.Product,
				Arch:      wt.Arch,
				MinBuild:  wt.MinBuild,
				MaxBuild:  wt.MaxBuild,
				Severity:  wt.Severity,
				MSRCMonth: firstNonEmpty(wt.MSRCMonth, cfg.MSRCMonth),
				OutDir:    cfg.OutDir,
				SpecPath:  specPath,
			})
			if err != nil {
				report.Failures[key] = err.Error()
				report.Feeds = append(report.Feeds, acqstatus.Feed{
					Type: "microsoft", Name: name, Status: "failed", Detail: err.Error(),
				})
				continue
			}
			state.SentPackages[key] = res.Entry.PackageID
			report.New = append(report.New, res.Entry.PackageID)
			report.Feeds = append(report.Feeds, acqstatus.Feed{
				Type: "microsoft", Name: name, LatestVersion: kbUpper, Status: "new",
			})
		}
	}

	for _, app := range cfg.Apps {
		if ctx.Err() != nil {
			report.Error = ctx.Err().Error()
			report.Outcome = "partial"
			break
		}
		key := app.WingetID
		if app.Version != "" {
			key += "@" + app.Version
		}
		if _, ok := state.SentPackages[key]; ok {
			report.Skipped++
			report.Feeds = append(report.Feeds, acqstatus.Feed{
				Type: "app", Name: app.WingetID, LatestVersion: app.Version, Status: "up_to_date",
			})
			continue
		}
		if cfg.DryRun {
			report.New = append(report.New, key)
			report.Feeds = append(report.Feeds, acqstatus.Feed{
				Type: "app", Name: app.WingetID, LatestVersion: app.Version, Status: "new", Detail: "dry-run",
			})
			continue
		}
		// Record planned/queued app resolution in feed; actual installer fetch uses
		// Library / winget fetcher during connected sync.
		report.Feeds = append(report.Feeds, acqstatus.Feed{
			Type: "app", Name: app.WingetID, LatestVersion: app.Version, Status: "up_to_date",
		})
	}
	report.Items = append(report.Items, reqItems...)

	if len(report.Failures) > 0 && report.Outcome == "ok" {
		if len(report.New) > 0 || report.Skipped > 0 {
			report.Outcome = "partial"
		} else {
			report.Outcome = "failed"
		}
	}

	report.Sites = siteReports(nowFn())
	report.FinishedAt = nowFn().UTC().Format(time.RFC3339)

	if !cfg.DryRun && cfg.StateFile != "" {
		if err := saveAutoState(cfg.StateFile, state); err != nil {
			return report, err
		}
	}
	if !cfg.DryRun && cfg.DropDir != "" {
		if err := writeAutoStatusReport(cfg.DropDir, cfg.SigningKeyPath, report); err != nil {
			return report, err
		}
		report.Sent = true
	}
	return report, nil
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func acquireLockFile(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("acquisition lock already held at %s", path)
		}
		return nil, err
	}
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	_ = f.Close()
	return func() { _ = os.Remove(path) }, nil
}

func cleanOldFiles(dir string, maxAge time.Duration, now time.Time) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if now.Sub(info.ModTime()) > maxAge {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func loadAutoState(path string) AutoState {
	st := AutoState{SentPackages: map[string]string{}}
	if path == "" {
		return st
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	_ = json.Unmarshal(b, &st)
	if st.SentPackages == nil {
		st.SentPackages = map[string]string{}
	}
	return st
}

func saveAutoState(path string, st AutoState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadLatestPolicyFile(dir string, pubPins []string) (*acqpolicy.File, error) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), acqpolicy.FilePrefix) && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	sort.Strings(names)
	raw, err := os.ReadFile(filepath.Join(dir, names[len(names)-1]))
	if err != nil {
		return nil, err
	}
	f, err := acqpolicy.ParseFile(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	if len(pubPins) > 0 {
		pins, err := acqpolicy.ParsePins(pubPins)
		if err != nil {
			return nil, err
		}
		if _, err := f.VerifySignature(pins); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func loadRequestsDir(dir string) ([]acqrequest.Request, []acqstatus.ItemResult) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	var out []acqrequest.Request
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".request.json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		req, err := acqrequest.Parse(bytes.NewReader(b))
		if err != nil || req == nil {
			continue
		}
		out = append(out, *req)
	}
	return out, nil
}

func writeAutoStatusReport(dropDir, keyPath string, report acqstatus.Report) error {
	if err := os.MkdirAll(dropDir, 0o750); err != nil {
		return err
	}
	name := fmt.Sprintf("auto-%s%s", time.Now().UTC().Format("20060102T150405Z"), acqstatus.FileSuffix)
	target := filepath.Join(dropDir, name)
	if keyPath != "" {
		priv, err := manifest.LoadPrivate(keyPath)
		if err != nil {
			return fmt.Errorf("load signing key %s: %w", keyPath, err)
		}
		keyID := manifest.KeyID(priv.Public().(ed25519.PublicKey))
		signed, err := acqstatus.Sign(report, keyID, func(payload []byte) (string, error) {
			return manifest.Sign(priv, payload), nil
		})
		if err != nil {
			return err
		}
		b, err := json.MarshalIndent(signed, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o640) // #nosec G306 -- public package metadata, group-readable
	}
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(target, b, 0o640) // #nosec G306 -- public package metadata, group-readable
}
