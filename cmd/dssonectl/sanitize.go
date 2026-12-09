package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/dataspace-security/dssone/internal/cdr"
)

// The Content Disarm & Reconstruction side of dssonectl: the sanitiser half of
// the gap docs/features/04-policy-enforcement.md names -- macros_present
// finds a VBA macro project, and until this command existed nothing acted
// on that beyond a policy's own allow/block choice.

func sanitizeUsage() {
	fmt.Fprint(os.Stderr, `dssonectl sanitize - Content Disarm & Reconstruction: strip VBA macros

Usage:
  dssonectl sanitize -out <output-file> <input-file>

Removes the VBA macro project (word/vbaProject.bin, xl/vbaProject.bin, or
ppt/vbaProject.bin -- the same three parts macros_present detects) from an
Office Open XML document, along with every relationship and content-type
declaration that references it. A document with no macro project is copied
through unchanged. See docs/features/04-policy-enforcement.md
("Content Disarm & Reconstruction") for what this does and does not cover.
`)
}

func runSanitize(args []string) error {
	fs := flag.NewFlagSet("sanitize", flag.ExitOnError)
	out := fs.String("out", "", "write the sanitised copy here (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		sanitizeUsage()
		return fmt.Errorf("sanitize: exactly one input file, please")
	}
	if *out == "" {
		return fmt.Errorf("sanitize: -out is required")
	}

	input, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	sanitized, stripped, err := cdr.Sanitize(input)
	if err != nil {
		return fmt.Errorf("sanitize: %w", err)
	}
	if err := os.WriteFile(*out, sanitized, 0o644); err != nil { // #nosec G306 G703 -- an operator's CLI writing the output path they named
		return err
	}
	if stripped {
		fmt.Printf("%s: macro project removed, wrote %s\n", fs.Arg(0), *out)
	} else {
		fmt.Printf("%s: no macro project found, copied unchanged to %s\n", fs.Arg(0), *out)
	}
	return nil
}
