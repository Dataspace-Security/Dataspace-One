
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/dataspace-security/dssone/internal/patch/acquire"
)

func runAcquireMSRC(args []string) error {
	fs := flag.NewFlagSet("acquire msrc", flag.ExitOnError)
	month := fs.String("month", "", "MSRC month, e.g. 2026-Oct")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `dssonectl acquire msrc -month 2026-Oct

Fetches the monthly CVRF document from MSRC and lists each KB with its
severity, products, and CVEs.
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *month == "" {
		return fmt.Errorf("-month is required (e.g. 2026-Oct)")
	}

	ctx := context.Background()
	msrc := acquire.NewMSRC()
	updates, err := msrc.Month(ctx, *month)
	if err != nil {
		return err
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "KB\tSEVERITY\tPRODUCTS\tCVES\n")
	for _, u := range updates {
		prods := ""
		if len(u.Products) > 0 {
			prods = u.Products[0]
			for _, p := range u.Products[1:] {
				prods += "; " + p
			}
		}
		cves := ""
		if len(u.CVEs) > 0 {
			cves = u.CVEs[0]
			for _, c := range u.CVEs[1:] {
				cves += ", " + c
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.KB, u.Severity, prods, cves)
	}
	tw.Flush()
	return nil
}
