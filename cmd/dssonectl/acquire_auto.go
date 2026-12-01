package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acquire"
)

func runAcquireAuto(args []string) error {
	fs := flag.NewFlagSet("acquire auto", flag.ExitOnError)
	cfgPath := fs.String("config", "", "JSON config file describing auto-acquisition targets and paths")
	source := fs.String("source", "", "source name recorded in status reports")
	outDir := fs.String("out", "", "output directory for downloaded updates and spec.json")
	workDir := fs.String("work", "", "staging directory cleaned after 14 days")
	requestsDir := fs.String("requests-dir", "", "directory containing .request.json and policy-*.json files")
	dropDir := fs.String("drop-dir", "", "drop directory where signed .status.json reports are written")
	stateFile := fs.String("state", "", "state JSON path for record-then-retry tracking")
	lockFile := fs.String("lock", "", "advisory lock file path")
	signingKey := fs.String("signing-key", "", "Ed25519 private key file to sign the status report")
	timeout := fs.Duration("timeout", 30*time.Minute, "time budget for the run (0 for no limit)")
	cleanDays := fs.Int("cleanup-days", 14, "delete staging files older than N days")
	skipSuperseded := fs.Bool("skip-superseded", true, "skip duplicate/superseded entries in the same run")
	dryRun := fs.Bool("dry-run", false, "plan and report without downloading or modifying state")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `dssonectl acquire auto [flags]

Run unattended acquisition with lock protection, time limit, record-then-retry
state tracking, superseded-update filtering, 14-day cleanup, and signed
status report generation.
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	var cfg acquire.AutoConfig
	if *cfgPath != "" {
		b, err := os.ReadFile(*cfgPath)
		if err != nil {
			return fmt.Errorf("read config: %w", err)
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return fmt.Errorf("parse config: %w", err)
		}
	}
	if *source != "" {
		cfg.Source = *source
	}
	if *outDir != "" {
		cfg.OutDir = *outDir
	}
	if *workDir != "" {
		cfg.WorkDir = *workDir
	}
	if *requestsDir != "" {
		cfg.RequestsDir = *requestsDir
	}
	if *dropDir != "" {
		cfg.DropDir = *dropDir
	}
	if *stateFile != "" {
		cfg.StateFile = *stateFile
	}
	if *lockFile != "" {
		cfg.LockFile = *lockFile
	}
	if *signingKey != "" {
		cfg.SigningKeyPath = *signingKey
	}
	if *timeout > 0 {
		cfg.TimeLimit = *timeout
	}
	if *cleanDays > 0 {
		cfg.CleanAfterDays = *cleanDays
	}
	cfg.SkipSuperseded = *skipSuperseded
	if *dryRun {
		cfg.DryRun = true
	}

	report, err := acquire.RunAuto(context.Background(), cfg)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}
