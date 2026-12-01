package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/auditexport"
)

func runVerifyAudit(args []string) error {
	fs := flag.NewFlagSet("verify-audit", flag.ExitOnError)
	dir := fs.String("dir", "", "audit export directory containing checkpoints.jsonl (required)")
	key := fs.String("key", "", "checkpoint public key file (PEM or raw base64, required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *key == "" {
		return fmt.Errorf("-dir and -key are required")
	}
	pub, err := manifest.LoadPublic(*key)
	if err != nil {
		return fmt.Errorf("load public key: %w", err)
	}
	rep, err := auditexport.VerifyDir(*dir, pub)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	if !rep.OK {
		return fmt.Errorf("audit verification failed (%d problems)", len(rep.Problems))
	}
	return nil
}
