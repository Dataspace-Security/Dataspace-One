// Command dsctl is the operator and developer CLI.
//
// Today it exposes the detection engine so detectors can be exercised against
// real files without deploying an agent. This is the loop the detection work
// runs in: change a detector, scan the corpus, look at what moved.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dataspace-security/dlp/internal/detection"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "scan":
		if err := runScan(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dsctl:", err)
			os.Exit(1)
		}
	case "detectors":
		for _, id := range detection.Default().IDs() {
			fmt.Println(id)
		}
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "dsctl: unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `dsctl - Dataspace DLP command line

Usage:
  dsctl scan [-min-confidence f] [-json] <file>...
  dsctl detectors
`)
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	minConf := fs.Float64("min-confidence", 0.4, "drop matches below this confidence")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("scan: no files given")
	}

	reg := detection.Default()
	opt := detection.DefaultOptions()
	opt.MinConfidence = *minConf

	for _, path := range fs.Args() {
		// Text extraction for PDF/OOXML/archives is not built yet; until it is,
		// scan treats every input as UTF-8 text.
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		res := reg.Scan(string(b), opt)

		if *asJSON {
			out := struct {
				File string           `json:"file"`
				Res  detection.Result `json:"result"`
			}{path, res}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(out); err != nil {
				return err
			}
			continue
		}

		fmt.Printf("%s\n  label: %s", filepath.Base(path), res.Label.Name)
		if res.Truncated {
			fmt.Print(" (truncated)")
		}
		fmt.Println()
		if len(res.Matches) == 0 {
			fmt.Println("  no matches")
			continue
		}
		for _, id := range reg.IDs() {
			if n := res.Counts[id]; n > 0 {
				fmt.Printf("  %-16s %4d  confidence %.2f\n", id, n, res.Confidence[id])
			}
		}
	}
	return nil
}
