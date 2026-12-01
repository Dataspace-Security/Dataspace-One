
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acquire"
)

func runAcquireLibrary(args []string) error {
	fs := flag.NewFlagSet("acquire library", flag.ExitOnError)
	id := fs.String("id", "", "winget package id (e.g. Microsoft.PowerShell)")
	version := fs.String("version", "", "specific version to resolve (default: latest)")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `dssonectl acquire library [-id <pkg>] [-version <ver>]

Resolve a winget package from the community manifests and print its
installer details and description. With no flags, lists all apps that
pmctl can import (id, name, version).
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()
	hc := acquire.DefaultHTTPClient()

	if *id != "" {
		resolved, err := acquire.ResolveWinget(ctx, hc, acquire.DefaultWingetURL, *id, *version, time.Now())
		if err != nil {
			return err
		}
		// ResolveWinget returns intel.Resolved; surface it as JSON.
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(resolved)
	}

	apps, _, err := acquire.WingetApps(ctx, hc, acquire.DefaultWingetURL, "")
	if err != nil {
		return err
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].ID < apps[j].ID })
	for _, a := range apps {
		fmt.Printf("%s\t%s\t%s\n", a.ID, a.Name, a.Version)
	}
	return nil
}
