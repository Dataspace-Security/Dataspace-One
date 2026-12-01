
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/dataspace-security/dssone/internal/patch/acquire"
)

func runAcquireCatalogSearch(args []string) error {
	fs := flag.NewFlagSet("acquire catalog-search", flag.ExitOnError)
	query := fs.String("query", "", "catalog search query (e.g. KB5044273)")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `dssonectl acquire catalog-search -query <text>

Search the Microsoft Update Catalog for the given query and print the
resulting updates as JSON.
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *query == "" {
		return fmt.Errorf("-query is required")
	}

	ctx := context.Background()
	cat := acquire.NewCatalog()
	res, err := cat.Search(ctx, *query)
	if err != nil {
		return err
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res.Updates)
}
