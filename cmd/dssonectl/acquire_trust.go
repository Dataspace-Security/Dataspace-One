package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/patch/trust"
)

func runAcquireTrust(args []string) error {
	fs := flag.NewFlagSet("acquire trust", flag.ExitOnError)
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `dssonectl acquire trust list [-dir /var/lib/offpatch/trust]
dssonectl acquire trust sign  -in <doc.json> -key <root.key> [-out <doc.trust.json>]
dssonectl acquire trust verify -in <doc.trust.json> -pub <root.pub>

Trust documents list the bundle-signing keys the isolated zone accepts,
signed by an offline root key.
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}

	switch sub {
	case "list":
		return runTrustList(fs)
	case "sign":
		return runTrustSign(fs)
	case "verify":
		return runTrustVerify(fs)
	case "-h", "--help", "help":
		fs.Usage()
		return nil
	default:
		fs.Usage()
		return fmt.Errorf("trust: unknown subcommand %q", sub)
	}
}

func runTrustList(fs *flag.FlagSet) error {
	dir := fs.String("dir", "/var/lib/offpatch/trust", "trust documents directory")
	if err := fs.Parse(fs.Args()); err != nil {
		return err
	}

	entries, err := os.ReadDir(*dir)
	if err != nil {
		return fmt.Errorf("reading trust dir: %w", err)
	}

	type listedDoc struct {
		name string
		s    trust.Signed
		doc  trust.Document
	}
	var docs []listedDoc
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
		docs = append(docs, listedDoc{name: e.Name(), s: s, doc: doc})
	}
	if len(docs) == 0 {
		fmt.Println("no trust documents found")
		return nil
	}

	fmt.Printf("FILE\tROOT KEY\tSEQUENCE\tISSUED AT\tACTIVE\tREVOKED\n")
	for _, d := range docs {
		active := 0
		for _, k := range d.doc.Keys {
			if k.Status == "active" {
				active++
			}
		}
		fmt.Printf("%s\t%s\t%d\t%s\t%d\t%d\n",
			d.name, d.s.RootKeyID, d.doc.Sequence, d.doc.IssuedAt, active, len(d.doc.Revoked))
	}
	return nil
}

func runTrustSign(fs *flag.FlagSet) error {
	in := fs.String("in", "", "input document JSON")
	keyPath := fs.String("key", "", "root private key (Ed25519 PEM)")
	out := fs.String("out", "", "output .trust.json path (default: <in>.trust.json)")
	if err := fs.Parse(fs.Args()); err != nil {
		return err
	}
	if *in == "" || *keyPath == "" {
		return errors.New("-in and -key are required")
	}
	if *out == "" {
		*out = *in + ".trust.json"
	}

	priv, err := manifest.LoadPrivate(*keyPath)
	if err != nil {
		return err
	}
	keyID := manifest.KeyID(priv.Public().(ed25519.PublicKey))

	b, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	var doc trust.Document
	if err := json.Unmarshal(b, &doc); err != nil {
		return err
	}

	signed, err := trust.Sign(doc, priv)
	if err != nil {
		return err
	}

	outb, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, outb, 0o644); err != nil { // #nosec G306 -- a public trust list the operator asked for
		return err
	}
	fmt.Printf("signed: %s  root_key: %s\n", *out, keyID)
	return nil
}

func runTrustVerify(fs *flag.FlagSet) error {
	in := fs.String("in", "", "input .trust.json file")
	pub := fs.String("pub", "", "root public key (Ed25519 PEM)")
	if err := fs.Parse(fs.Args()); err != nil {
		return err
	}
	if *in == "" || *pub == "" {
		return errors.New("-in and -pub are required")
	}

	b, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	signed, err := trust.Parse(b)
	if err != nil {
		return err
	}
	pubKey, err := manifest.ParsePublic(*pub)
	if err != nil {
		return err
	}
	doc, err := trust.Verify(signed, pubKey)
	if err != nil {
		return err
	}
	fmt.Printf("valid  sequence=%d  issued=%s  keys=%d  revoked=%d\n",
		doc.Sequence, doc.IssuedAt, len(doc.Keys), len(doc.Revoked))
	for _, k := range doc.Keys {
		status := k.Status
		fmt.Printf("  %s  %s  %s\n", k.KeyID, status, strings.Join(k.Sources, ", "))
	}
	for _, r := range doc.Revoked {
		fmt.Printf("  revoked  %s  (%s)\n", r.KeyID, r.Reason)
	}
	return nil
}
