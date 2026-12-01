
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/dataspace-security/dssone/internal/patch/acquire"
)

func runAcquireFetch(args []string) error {
	fs := flag.NewFlagSet("acquire fetch", flag.ExitOnError)
	kb := fs.String("kb", "", "KB number (e.g. KB5044273)")
	product := fs.String("product", "", "Windows product name (e.g. \"Windows 11 Version 24H2\")")
	arch := fs.String("arch", "x64", "architecture: x64 | x86 | arm64")
	match := fs.String("match", "", "optional extra title substring to disambiguate")
	fileMatch := fs.String("file", "", "optional substring to pick one of several files")
	minBuild := fs.Int("min-build", 0, "minimum build number")
	maxBuild := fs.Int("max-build", 0, "maximum build number")
	severity := fs.String("severity", "", "severity: critical | important | moderate | low")
	msrcMonth := fs.String("msrc-month", "", "MSRC month for severity lookup (e.g. 2026-Oct)")
	productCode := fs.String("product-code", "", "MSI product code GUID (required for .msi files)")
	outDir := fs.String("out", "", "output directory")
	specPath := fs.String("spec", "", "spec.json path to upsert into")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `dssonectl acquire fetch -kb <KB> -product <name> -out <dir> -spec <file>

Download a Windows update from the Microsoft Update Catalog, verify its
hash, and write a spec.json entry for `+"`dssonectl patch build`"+`.

After a successful fetch the spec entry is printed as JSON.
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kb == "" || *product == "" || *outDir == "" || *specPath == "" {
		return errors.New("-kb, -product, -out and -spec are required")
	}

	ctx := context.Background()
	cat := acquire.NewCatalog()
	msrc := acquire.NewMSRC()

	result, err := acquire.FetchKB(ctx, cat, msrc, acquire.FetchKBOptions{
		KB:          *kb,
		Product:     *product,
		Arch:        *arch,
		Match:       *match,
		FileMatch:   *fileMatch,
		MinBuild:    *minBuild,
		MaxBuild:    *maxBuild,
		Severity:    *severity,
		MSRCMonth:   *msrcMonth,
		ProductCode: *productCode,
		OutDir:      *outDir,
		SpecPath:    *specPath,
	})
	if err != nil {
		return err
	}

	out := struct {
		Entry    acquire.SpecEntry `json:"entry"`
		Replaced bool              `json:"replaced"`
		Warnings []string          `json:"warnings,omitempty"`
	}{
		Entry:    result.Entry,
		Replaced: result.Replaced,
		Warnings: result.Warnings,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
