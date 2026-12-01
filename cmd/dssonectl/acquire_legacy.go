
package main

import (
	"fmt"
	"os"

	"github.com/dataspace-security/dssone/internal/patch/acquire"
	"github.com/dataspace-security/dssone/internal/patch/trust"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// acquireCommands is the dispatch table for `dssonectl acquire <subcommand>`.
var acquireCommands = map[string]func([]string) error{}

func init() {
	acquireCommands = map[string]func([]string) error{
		"auto":           runAcquireAuto,
		"msrc":           runAcquireMSRC,
		"catalog-search": runAcquireCatalogSearch,
		"fetch":          runAcquireFetch,
		"fetch-url":      runAcquireFetchURL,
		"library":        runAcquireLibrary,
		"trust":          runAcquireTrust,
		"trust-signer":   runAcquireTrustSigner,
		"wsus-import":    runAcquireWSUSImport,
	}
	_ = acquire.NewCatalog()
	_ = acquire.NewMSRC()
	_ = trust.FileSuffix
	_ = manifest.KeyID(nil)
}

func acquireUsage() {
	fmt.Fprint(os.Stderr, `dssonectl acquire - acquisition zone CLI

Usage:
  dssonectl acquire auto           [-config acquire.json] [-dry-run] [-drop-dir /var/lib/dssone/inbox]
  dssonectl acquire msrc           -month 2026-Oct
  dssonectl acquire catalog-search -query "KB5044273"
  dssonectl acquire fetch          -kb KB5044273 -product "Windows 11 Version 24H2" -arch x64 -out /tmp/pkgs -spec /tmp/spec.json
  dssonectl acquire fetch-url      -url https://... -sha256 <hex> -vendor "ACME" -package-id acme-cli -title "ACME CLI" -severity critical -out /tmp/pkgs -spec /tmp/spec.json
  dssonectl acquire library        [-id Microsoft.PowerShell] [-version 7.5.0]
  dssonectl acquire trust          list [-dir /var/lib/offpatch/trust]
  dssonectl acquire trust          sign  -in <doc.json> -key <root.key> [-out <doc.trust.json>]
  dssonectl acquire trust          verify -in <doc.trust.json> -pub <root.pub>
  dssonectl acquire trust-signer   list [-dir /var/lib/offpatch/trust]
`)
}
