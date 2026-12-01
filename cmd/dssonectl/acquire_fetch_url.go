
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

func runAcquireFetchURL(args []string) error {
	fs := flag.NewFlagSet("acquire fetch-url", flag.ExitOnError)
	url := fs.String("url", "", "HTTPS URL to the vendor file")
	sha256 := fs.String("sha256", "", "SHA-256 of the file (64 hex chars)")
	fileName := fs.String("file", "", "output file name (default: last path segment of the URL)")
	packageID := fs.String("package-id", "", "package id for the spec entry")
	title := fs.String("title", "", "human-readable title")
	vendor := fs.String("vendor", "", "vendor name")
	kind := fs.String("kind", "", "installer kind: msi | msu | exe | zip | msix")
	version := fs.String("version", "", "package version")
	severity := fs.String("severity", "", "severity: critical | important | moderate | low")
	outDir := fs.String("out", "", "output directory")
	specPath := fs.String("spec", "", "spec.json path to upsert into")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `dssonectl acquire fetch-url -url <https://...> -sha256 <hex> -vendor <name> -package-id <id> -title <name> -severity <level> -out <dir> -spec <file>

Download a vendor file over HTTPS, verify it against the operator-supplied
SHA-256, and write a spec.json entry. The file must be served over HTTPS;
unverified downloads are refused.
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *url == "" || *sha256 == "" || *vendor == "" || *packageID == "" || *title == "" || *severity == "" || *outDir == "" || *specPath == "" {
		return errors.New("-url, -sha256, -vendor, -package-id, -title, -severity, -out and -spec are required")
	}

	ctx := context.Background()
	result, err := acquire.FetchURL(ctx, acquire.FetchURLOptions{
		URL:       *url,
		SHA256:    *sha256,
		FileName:  *fileName,
		PackageID: *packageID,
		Title:     *title,
		Vendor:    *vendor,
		Kind:      *kind,
		Version:   *version,
		Severity:  *severity,
		OutDir:    *outDir,
		SpecPath:  *specPath,
	})
	if err != nil {
		return err
	}

	out := struct {
		Entry    acquire.SpecEntry `json:"entry"`
		Replaced bool              `json:"replaced"`
	}{
		Entry:    result.Entry,
		Replaced: result.Replaced,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
