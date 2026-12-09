package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/license"
)

// The licensing side of dssonectl. Two of these three subcommands are vendor tools
// and one is a customer tool:
//
//	keygen  -- vendor, once. Mints the signing key whose public half is stamped
//	           into release binaries.
//	issue   -- vendor, per agreement. Needs the private key.
//	show    -- either. Reads a licence back and says what it contains, which is
//	           what an operator wants before installing one and what support
//	           wants when a deployment says the licence is bad.
//
// They live in the operator CLI rather than in a private repository because the
// format is not a secret -- the private key is, and it is not here.

func licenseUsage() {
	fmt.Fprint(os.Stderr, `dssonectl license - offline licence files

Usage:
  dssonectl license keygen -out <private-key-file>
  dssonectl license issue  -key <private-key-file> -customer <name> -devices <n> -days <n> [flags]
  dssonectl license show   [-pubkey <base64>] <license-file>

issue flags:
  -id <string>          vendor reference (default: generated from the date)
  -edition <string>     what was bought (default "private")
  -deployment <uuid>    bind to one installation; the server logs its id at start
  -not-before <date>    YYYY-MM-DD (default: today)
  -days <n>             term length from -not-before
  -note <string>        free text shown to the operator
  -out <file>           write here instead of stdout
`)
}

func runLicense(args []string) error {
	if len(args) == 0 {
		licenseUsage()
		return fmt.Errorf("license: no subcommand")
	}
	switch args[0] {
	case "keygen":
		return runLicenseKeygen(args[1:])
	case "issue":
		return runLicenseIssue(args[1:])
	case "show":
		return runLicenseShow(args[1:])
	case "-h", "--help", "help":
		licenseUsage()
		return nil
	default:
		licenseUsage()
		return fmt.Errorf("license: unknown subcommand %q", args[0])
	}
}

func runLicenseKeygen(args []string) error {
	fs := flag.NewFlagSet("license keygen", flag.ExitOnError)
	out := fs.String("out", "", "write the private key here (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("keygen: -out is required")
	}
	// Never to stdout, and never to a path that already exists. A signing key
	// printed into a terminal is a signing key in a scrollback buffer and a shell
	// history, and one written over an existing file is every licence ever issued
	// becoming unverifiable.
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("keygen: %s already exists; refusing to overwrite a signing key", *out)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out,
		[]byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return err
	}

	fmt.Printf("private key  %s (mode 0600 -- back it up; losing it means no new licences)\n", *out)
	fmt.Printf("public key   %s\n", base64.StdEncoding.EncodeToString(pub))
	fmt.Printf("fingerprint  %s\n\n", license.KeyFingerprint(pub))
	fmt.Printf("Stamp the public key into release builds:\n")
	fmt.Printf("  -ldflags \"-X %s.VendorPublicKeyBase64=%s\"\n",
		"github.com/dataspace-security/dssone/internal/license",
		base64.StdEncoding.EncodeToString(pub))
	return nil
}

func runLicenseIssue(args []string) error {
	fs := flag.NewFlagSet("license issue", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file from `dssonectl license keygen` (required)")
	id := fs.String("id", "", "vendor reference (default: generated from the date)")
	customer := fs.String("customer", "", "legal entity (required)")
	edition := fs.String("edition", "private", "what was bought")
	deployment := fs.String("deployment", "", "bind to one installation id; empty means unbound")
	notBefore := fs.String("not-before", "", "YYYY-MM-DD (default: today)")
	days := fs.Int("days", 365, "term length in days from -not-before")
	devices := fs.Int("devices", 0, "seat count (required)")
	note := fs.String("note", "", "free text shown to the operator")
	out := fs.String("out", "", "write here instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *customer == "" || *devices == 0 {
		return fmt.Errorf("issue: -key, -customer and -devices are required")
	}

	priv, err := readPrivateKey(*keyPath)
	if err != nil {
		return err
	}

	start := time.Now().UTC().Truncate(24 * time.Hour)
	if *notBefore != "" {
		if start, err = time.Parse("2006-01-02", *notBefore); err != nil {
			return fmt.Errorf("issue: -not-before: %w", err)
		}
	}
	if *id == "" {
		*id = fmt.Sprintf("DS-%s-%s", start.Format("20060102"), shortSlug(*customer))
	}

	lic := license.License{
		ID:         *id,
		Customer:   *customer,
		Edition:    *edition,
		Deployment: *deployment,
		IssuedAt:   time.Now().UTC().Truncate(time.Second),
		NotBefore:  start,
		// Whole days from the start, so a one-year licence issued on the 3rd
		// expires on the 3rd and an operator can check the arithmetic by eye.
		ExpiresAt:  start.AddDate(0, 0, *days),
		MaxDevices: *devices,
		Note:       *note,
	}
	token, err := license.Sign(priv, lic)
	if err != nil {
		return err
	}

	if *out != "" {
		if err := os.WriteFile(*out, []byte(token+"\n"), 0o644); err != nil { // #nosec G306 -- a signed licence token, public by design
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", *out)
		return printLicense(lic, license.KeyFingerprint(priv.Public().(ed25519.PublicKey)))
	}
	fmt.Println(token)
	return nil
}

func runLicenseShow(args []string) error {
	fs := flag.NewFlagSet("license show", flag.ExitOnError)
	pubkey := fs.String("pubkey", "", "verify with this base64 key instead of the build's")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("show: one licence file, please")
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}

	var key ed25519.PublicKey
	source := "build"
	if *pubkey != "" {
		if key, err = license.ParsePublicKey(*pubkey); err != nil {
			return err
		}
		source = "-pubkey"
	} else if key, source, err = license.VendorKey(); err != nil {
		return fmt.Errorf("%w (this build carries no vendor key; pass -pubkey)", err)
	}

	lic, err := license.Parse(key, string(raw))
	if err != nil {
		return err
	}
	fmt.Printf("verified against the %s key\n\n", source)
	return printLicense(lic, license.KeyFingerprint(key))
}

func printLicense(lic license.License, fingerprint string) error {
	bound := lic.Deployment
	if bound == "" {
		bound = "(unbound -- valid on any installation)"
	}
	fmt.Printf("id           %s\n", lic.ID)
	fmt.Printf("customer     %s\n", lic.Customer)
	fmt.Printf("edition      %s\n", lic.Edition)
	fmt.Printf("deployment   %s\n", bound)
	fmt.Printf("seats        %d\n", lic.MaxDevices)
	fmt.Printf("term         %s to %s\n",
		lic.NotBefore.Format("2006-01-02"), lic.ExpiresAt.Format("2006-01-02"))
	fmt.Printf("status       %s\n", lic.StatusAt(time.Now()))
	fmt.Printf("signed by    %s\n", fingerprint)
	if lic.Note != "" {
		fmt.Printf("note         %s\n", lic.Note)
	}
	return nil
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("private key %s: not base64: %w", path, err)
	}
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key %s: %d bytes, want %d", path, len(b), ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(b), nil
}

// shortSlug turns a customer name into something safe to put in an id.
func shortSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
		if b.Len() == 6 {
			break
		}
	}
	if b.Len() == 0 {
		return "X"
	}
	return b.String()
}
