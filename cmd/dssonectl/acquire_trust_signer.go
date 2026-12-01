
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/dataspace-security/dssone/internal/patch/trust"
)

// runAcquireTrustSigner lists or manages the bundle-signer keys known to a
// trust document. It does not change anything on disk; it inspects the key
// material already referenced by trust documents.
func runAcquireTrustSigner(args []string) error {
	fs := flag.NewFlagSet("acquire trust-signer", flag.ExitOnError)
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `dssonectl acquire trust-signer list [-dir /var/lib/offpatch/trust]

Inspect the bundle-signing keys referenced by trust documents.
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	switch sub {
	case "list":
		return runTrustSignerList(fs)
	case "-h", "--help", "help":
		fs.Usage()
		return nil
	default:
		fs.Usage()
		return fmt.Errorf("trust-signer: unknown subcommand %q", sub)
	}
}

func runTrustSignerList(fs *flag.FlagSet) error {
	dir := fs.String("dir", "/var/lib/offpatch/trust", "trust documents directory")
	if err := fs.Parse(fs.Args()); err != nil {
		return err
	}

	entries, err := os.ReadDir(*dir)
	if err != nil {
		return fmt.Errorf("reading trust dir: %w", err)
	}

	type signerRow struct {
		keyID    string
		pub      string
		status   string
		sources  []string
		docs     []string
	}
	rows := map[string]*signerRow{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), trust.FileSuffix) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(*dir, e.Name()))
		if err != nil {
			continue
		}
		s, err := trust.Parse(b)
		if err != nil {
			continue
		}
		var doc trust.Document
		if err := json.Unmarshal([]byte(s.Document), &doc); err != nil {
			continue
		}
		for _, k := range doc.Keys {
			r, ok := rows[k.KeyID]
			if !ok {
				r = &signerRow{keyID: k.KeyID, pub: k.PublicKey, status: k.Status, sources: k.Sources}
				rows[k.KeyID] = r
			}
			r.docs = append(r.docs, e.Name())
			if k.Status != r.status {
				r.status = k.Status // last-wins for display
			}
		}
	}

	if len(rows) == 0 {
		fmt.Println("no signer keys found")
		return nil
	}

	keys := make([]*signerRow, 0, len(rows))
	for _, r := range rows {
		keys = append(keys, r)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].keyID < keys[j].keyID })

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "KEY ID\tSTATUS\tSOURCES\tPUBLIC KEY\tDOCUMENTS\n")
	for _, r := range keys {
		// Show only the first 40 chars of the PEM public key to keep the column readable.
		pub := strings.ReplaceAll(r.pub, "\n", " ")
		if len(pub) > 40 {
			pub = pub[:37] + "..."
		}
		sort.Strings(r.docs)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			r.keyID, r.status, strings.Join(r.sources, ", "), pub, strings.Join(r.docs, ", "))
	}
	tw.Flush()
	return nil
}
