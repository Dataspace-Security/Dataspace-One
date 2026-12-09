package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/content"
	"github.com/dataspace-security/dssone/internal/license"
)

// The detector content pack side of dssonectl.
//
//	sign  -- vendor. Turns a JSON pack into a signed token.
//	show  -- either. Verifies one and prints what it changes, which is what an
//	         operator wants before copying a file into a bank.
//
// The pack is authored as plain JSON on purpose. It is reviewed by people, it
// belongs in version control beside the corpus it is measured against, and a
// bespoke format would make both harder for no benefit.

func contentUsage() {
	fmt.Fprint(os.Stderr, `dssonectl content - signed detector content packs

Usage:
  dssonectl content sign -key <private-key-file> -in <pack.json> [-out <pack.dscon>]
  dssonectl content show [-pubkey <base64>] <pack.dscon>

A pack is JSON:

  {
    "version": 7,
    "released": "2026-09-01T00:00:00Z",
    "notes": "New UPI handles.",
    "min_engine": 1,
    "tables": { "upi_handles": ["newpsp", "fam"] },
    "terms":  { "ifsc": ["beneficiary"] },
    "patterns": [
      {
        "id": "acme_api_token",
        "regex": "\\bacme_[a-z]{2}_[A-Za-z0-9]{24}\\b",
        "context": ["token", "secret"],
        "require_evidence": true,
        "redact": "mask_all"
      }
    ]
  }

Measure a pack against the labelled corpus before shipping it:
  dssonectl accuracy -content <pack.dscon>
`)
}

func runContent(args []string) error {
	if len(args) == 0 {
		contentUsage()
		return fmt.Errorf("content: no subcommand")
	}
	switch args[0] {
	case "sign":
		return runContentSign(args[1:])
	case "show":
		return runContentShow(args[1:])
	case "-h", "--help", "help":
		contentUsage()
		return nil
	default:
		contentUsage()
		return fmt.Errorf("content: unknown subcommand %q", args[0])
	}
}

func runContentSign(args []string) error {
	fs := flag.NewFlagSet("content sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file from `dssonectl license keygen` (required)")
	in := fs.String("in", "", "pack JSON (required)")
	out := fs.String("out", "", "write here instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *in == "" {
		return fmt.Errorf("sign: -key and -in are required")
	}

	priv, err := readPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}

	var pack content.Pack
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	// Unknown fields are refused at authoring time, unlike at parse time. A
	// typo'd key in a pack we are about to sign means a change the author
	// believes they made and did not; on the receiving side the same strictness
	// would make every pack version-locked to a binary.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pack); err != nil {
		return fmt.Errorf("sign: %s: %w", *in, err)
	}

	token, err := content.Sign(priv, pack)
	if err != nil {
		return err
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(token+"\n"), 0o644); err != nil { // #nosec G306 -- a signed content pack token, public by design
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", *out)
		return printPack(pack, license.KeyFingerprint(priv.Public().(ed25519.PublicKey)))
	}
	fmt.Println(token)
	return nil
}

func runContentShow(args []string) error {
	fs := flag.NewFlagSet("content show", flag.ExitOnError)
	pubkey := fs.String("pubkey", "", "verify with this base64 key instead of the build's")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("show: one pack file, please")
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	key, source, err := contentKey(*pubkey)
	if err != nil {
		return err
	}
	pack, err := content.Parse(key, string(raw))
	if err != nil {
		return err
	}
	fmt.Printf("verified against the %s key\n\n", source)
	return printPack(pack, license.KeyFingerprint(key))
}

func contentKey(override string) (ed25519.PublicKey, string, error) {
	if override != "" {
		key, err := license.ParsePublicKey(override)
		return key, "-pubkey", err
	}
	key, source, err := license.VendorKey()
	if err != nil {
		return nil, source, fmt.Errorf("%w (this build carries no vendor key; pass -pubkey)", err)
	}
	return key, source, nil
}

// printPack says what a pack changes, in the terms an operator cares about.
// "Adds 4 handles to upi_handles" is reviewable; a JSON dump is not.
func printPack(p content.Pack, fingerprint string) error {
	fmt.Printf("version      %d\n", p.Version)
	fmt.Printf("released     %s\n", p.Released.Format("2006-01-02"))
	fmt.Printf("min engine   %d (this build is %d)\n", p.MinEngine, content.Engine)
	fmt.Printf("signed by    %s\n", fingerprint)
	if p.Notes != "" {
		fmt.Printf("notes        %s\n", p.Notes)
	}
	fmt.Println()

	for _, name := range sortedKeys(p.Tables) {
		fmt.Printf("table   %-16s +%d entries: %s\n", name, len(p.Tables[name]),
			strings.Join(p.Tables[name], ", "))
	}
	for _, id := range sortedKeys(p.Terms) {
		fmt.Printf("terms   %-16s +%d: %s\n", id, len(p.Terms[id]),
			strings.Join(p.Terms[id], ", "))
	}
	for _, spec := range p.Patterns {
		fmt.Printf("detector %-15s %s\n", spec.ID, spec.Regex)
		fmt.Printf("         %-15s redact=%s evidence=%v base=%.2f\n",
			"", spec.Redact, spec.RequireEvidence, patternBase(spec))
	}

	// The set it produces, so "does it actually build" is answered by the tool
	// rather than by a deployment.
	set, err := p.Registry()
	if err != nil {
		return err
	}
	fmt.Printf("\n%d detectors after applying this pack\n", len(set.IDs()))
	return nil
}

func patternBase(s detection.PatternSpec) float64 {
	if s.Base == 0 {
		return detection.ConfStructural
	}
	return s.Base
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// registryFor builds the detector set, optionally with a content pack applied.
//
// The reason -content exists on `scan` and `accuracy` and not only on the
// server: a content pack changes what a fleet detects, and the only honest way
// to know what it changed is to measure it against the labelled corpus before
// anybody ships it. A pack that raises recall on one identifier and quietly
// costs four points of precision on another is exactly the change that is
// invisible without this, and exactly the change that generates a hundred false
// positives a day in a bank.
func registryFor(packPath string) (*detection.Registry, error) {
	if packPath == "" {
		return detection.Default(), nil
	}
	raw, err := os.ReadFile(packPath)
	if err != nil {
		return nil, err
	}
	key, _, err := contentKey("")
	if err != nil {
		return nil, err
	}
	pack, err := content.Parse(key, string(raw))
	if err != nil {
		return nil, err
	}
	return pack.Registry()
}
