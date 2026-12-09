package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/dataspace-security/dssone/internal/patch/acquire"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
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
	cves := fs.String("cves", "", "comma-separated CVE ids the vendor says this fixes")
	reboot := fs.String("reboot", "", "reboot requirement: none | may | always | unknown (default: from the package where reliable, else unknown)")
	recovery := fs.String("recovery", "", "declared recovery: uninstall | reinstall_previous | vendor | reimage | none | unknown (default: what the agent can do for the kind)")
	recoveryLimits := fs.String("recovery-limitations", "", "plain-text limitations of the declared recovery, shown to approvers")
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

	var rec *manifest.Recovery
	if *recovery != "" {
		if !manifest.ValidRecoveryMethod(*recovery) {
			return fmt.Errorf("-recovery %q is not a recovery method", *recovery)
		}
		rec = &manifest.Recovery{Method: *recovery, Limitations: *recoveryLimits}
	} else if *recoveryLimits != "" {
		return errors.New("-recovery-limitations needs -recovery")
	}
	var cveList []string
	for _, c := range strings.Split(*cves, ",") {
		if c = strings.TrimSpace(c); c != "" {
			if !manifest.ValidCVE(strings.ToUpper(c)) {
				return fmt.Errorf("-cves: %q is not a CVE id", c)
			}
			cveList = append(cveList, c)
		}
	}

	ctx := context.Background()
	result, err := acquire.FetchURL(ctx, acquire.FetchURLOptions{
		CVEs:      cveList,
		Reboot:    *reboot,
		Recovery:  rec,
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
