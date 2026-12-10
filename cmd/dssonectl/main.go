// Command dssonectl is the operator and developer CLI.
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
	"runtime"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/corpus"
	"github.com/dataspace-security/dssone/internal/extract"
)

// Stamped at link time by scripts/build-release.sh, so an operator can tell
// which build they are holding and check it against the published checksums.
var (
	version = "0.0.0-dev"
	commit  = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "scan":
		if err := runScan(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "accuracy":
		if err := runAccuracy(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "version":
		fmt.Printf("dssonectl %s\ncommit  %s\nbuilt with %s\n", version, commit, runtime.Version())
	case "content":
		if err := runContent(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "license":
		if err := runLicense(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "label":
		if err := runLabel(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "sanitize":
		if err := runSanitize(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "patch":
		if err := runPatch(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "verify-report":
		if err := runVerifyReport(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "verify-audit":
		if err := runVerifyAudit(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "acquire":
		if len(os.Args) < 3 {
			acquireUsage()
			os.Exit(2)
		}
		handler, ok := acquireCommands[os.Args[2]]
		if !ok {
			fmt.Fprintf(os.Stderr, "dssonectl acquire: unknown subcommand %q\n", os.Args[2])
			acquireUsage()
			os.Exit(2)
		}
		if err := handler(os.Args[3:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "upgrade":
		if err := runUpgrade(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "support-bundle":
		if err := runSupportBundle(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "dssonectl:", err)
			os.Exit(1)
		}
	case "detectors":
		for _, id := range detection.Default().IDs() {
			fmt.Println(id)
		}
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "dssonectl: unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `dssonectl - Dataspace One command line

Usage:
  dssonectl scan [-min-confidence f] [-json] [-labels file] <file>...
  dssonectl accuracy [-min-confidence f] [-v]
  dssonectl license keygen | issue | show
  dssonectl content sign | show
  dssonectl label [-labels file] set | show | clear
  dssonectl sanitize -out <file> <file>
  dssonectl patch keygen | build | inspect | lifecycle | send
  dssonectl verify-report -file <pack> -key <public key file> [-sig <base64 sig>] [-key-id <id>]
  dssonectl verify-audit  -dir <export dir> -key <public key file>
  dssonectl upgrade plan | apply | rollback   (on-prem upgrade with pre-upgrade backup)
  dssonectl support-bundle -consent [-server URL -token-file F | -offline]
  dssonectl detectors
  dssonectl version
`)
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	minConf := fs.Float64("min-confidence", 0.4, "drop matches below this confidence")
	asJSON := fs.Bool("json", false, "emit JSON")
	packPath := fs.String("content", "", "apply a signed detector content pack")
	labelsPath := fs.String("labels", "", "workspace label hierarchy, one name and rank per line")
	if err := fs.Parse(args); err != nil {
		return err
	}
	custom, err := loadLabelFile(*labelsPath)
	if err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("scan: no files given")
	}

	reg, err := registryFor(*packPath)
	if err != nil {
		return err
	}
	opt := detection.DefaultOptions()
	opt.MinConfidence = *minConf

	for _, path := range fs.Args() {
		// Documents and archives are read for their text the way the agent
		// reads them (internal/extract); anything else is scanned as UTF-8.
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text, fileOpt := string(b), opt
		if x, ok := extract.Text(b, opt.MaxBytes); ok {
			text, fileOpt.Container = x.Text, string(b)
		}
		res := reg.Scan(text, fileOpt)

		// The same raise-never-lower rule the decision loop and discovery
		// scanner already apply (internal/agent/decision/loop.go,
		// internal/agent/discovery/scanner.go): a <path>.dlplabel sidecar
		// only ever raises the detector-derived label, and only when it
		// outranks it. Without this, a document with no regulated identifier
		// for any detector to find -- sensitive purely by context, exactly
		// the case the sidecar exists for -- scanned as though the sidecar
		// were not there, which is the one place `dssonectl scan`'s own output
		// diverged from what actually happens on the endpoint.
		//
		// Without -labels, LabelFloorIn sees no custom set, so a sidecar
		// naming a workspace label is not recognised, the same quiet way a
		// typo is. With -labels, that name is a floor.
		var userApplied bool
		if floor, ok := detection.LabelFloorIn(custom, path); ok && res.Label.Rank < floor.Rank {
			res.Label = floor
			userApplied = true
		}

		if *asJSON {
			out := struct {
				File        string           `json:"file"`
				Res         detection.Result `json:"result"`
				UserApplied bool             `json:"user_applied,omitempty"`
			}{path, res, userApplied}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(out); err != nil {
				return err
			}
			continue
		}

		fmt.Printf("%s\n  label: %s", filepath.Base(path), res.Label.Name)
		if userApplied {
			fmt.Print(" (via label floor)")
		}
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

// runAccuracy measures the engine against the labelled corpus.
//
// docs/DETECTION.md §3 asks for this before every release. It is a command as
// well as a test because the loop the detection work runs in is "change a
// detector, see what moved", and a number you have to run `go test -v` to read
// is a number nobody reads.
func runAccuracy(args []string) error {
	fs := flag.NewFlagSet("accuracy", flag.ExitOnError)
	minConf := fs.Float64("min-confidence", 0.4, "drop matches below this confidence")
	verbose := fs.Bool("v", false, "list every document that differs from ground truth")
	packPath := fs.String("content", "", "measure with a signed detector content pack applied")
	if err := fs.Parse(args); err != nil {
		return err
	}

	opt := detection.DefaultOptions()
	opt.MinConfidence = *minConf

	reg, err := registryFor(*packPath)
	if err != nil {
		return err
	}
	report := corpus.Build().Score(reg, opt)
	fmt.Print(report.String())

	failures := report.Failures()
	if len(failures) == 0 {
		return nil
	}

	fmt.Printf("\n%d document(s) differ from ground truth", len(failures))
	if !*verbose {
		fmt.Println("; re-run with -v to list them")
		return nil
	}
	fmt.Println(":")
	for _, f := range failures {
		fmt.Printf("  %s\n", f)
	}
	return nil
}
