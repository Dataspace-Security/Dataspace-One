// Command dssone-crx packs the browser extension into a signed CRX3 and
// writes the update manifest that points browsers at it. It is what
// scripts/build-extension.sh runs; there is no Chrome in the build to run
// `--pack-extension` with.
//
//	dssone-crx pack -key key.pem -dir stage -out dssone.crx [-set-manifest-key]
//	dssone-crx update-xml -crx dssone.crx -codebase https://one.example.com/downloads/extension/dssone.crx
//	dssone-crx id -key key.pem | -manifest manifest.json | -crx dssone.crx
//	dssone-crx pubkey -key key.pem      the manifest `key` for a key (public)
//	dssone-crx genkey -out key.pem      a throwaway key, for development builds
//
// It never prints a private key.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dataspace-security/dssone/internal/crx"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "pack":
		err = pack(os.Args[2:])
	case "update-xml":
		err = updateXML(os.Args[2:])
	case "id":
		err = id(os.Args[2:])
	case "pubkey":
		err = pubkey(os.Args[2:])
	case "genkey":
		err = genkey(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dssone-crx:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: dssone-crx pack|update-xml|id|pubkey|genkey [flags]")
	os.Exit(2)
}

func loadKey(path string) (*crx.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("-key is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return crx.LoadPrivateKey(raw)
}

func pack(args []string) error {
	fs := flag.NewFlagSet("pack", flag.ExitOnError)
	keyPath := fs.String("key", "", "PEM RSA private key the extension is signed with")
	dir := fs.String("dir", "", "the extension's files, exactly as they are to ship")
	out := fs.String("out", "", "where to write the .crx")
	setKey := fs.Bool("set-manifest-key", false, "rewrite manifest.json's key to the signing key's (a development build signed with a throwaway key)")
	_ = fs.Parse(args)
	if *dir == "" || *out == "" {
		return errors.New("pack needs -dir and -out")
	}
	key, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	if *setKey {
		if err := setManifestKey(filepath.Join(*dir, "manifest.json"), key); err != nil {
			return err
		}
	}
	if err := checkManifestFiles(*dir); err != nil {
		return err
	}
	archive, err := crx.ZipDir(*dir)
	if err != nil {
		return err
	}
	b, err := crx.Pack(archive, key)
	if err != nil {
		return err
	}
	// Read back exactly as the server and a browser will: a manifest key that
	// names a different extension is refused here, not on ten thousand
	// machines.
	p, err := crx.Parse(b)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil { // #nosec G306 -- a public extension package
		return err
	}
	fmt.Printf("%s %s %s\n", p.ID, p.Manifest.Version, *out)
	return nil
}

func updateXML(args []string) error {
	fs := flag.NewFlagSet("update-xml", flag.ExitOnError)
	crxPath := fs.String("crx", "", "the package to describe")
	codebase := fs.String("codebase", "", "the URL the package is downloaded from")
	out := fs.String("out", "", "where to write update.xml (default stdout)")
	_ = fs.Parse(args)
	if *crxPath == "" || *codebase == "" {
		return errors.New("update-xml needs -crx and -codebase")
	}
	b, err := os.ReadFile(*crxPath)
	if err != nil {
		return err
	}
	p, err := crx.Parse(b)
	if err != nil {
		return err
	}
	doc := crx.UpdateXML(p.ID, p.Manifest.Version, *codebase, b)
	if *out == "" {
		_, err = os.Stdout.Write(doc)
		return err
	}
	return os.WriteFile(*out, doc, 0o644) // #nosec G306 G703 -- an operator's build tool writing the output path they named
}

func id(args []string) error {
	fs := flag.NewFlagSet("id", flag.ExitOnError)
	keyPath := fs.String("key", "", "PEM RSA private key")
	manifest := fs.String("manifest", "", "manifest.json carrying `key`")
	crxPath := fs.String("crx", "", "a .crx package")
	_ = fs.Parse(args)
	switch {
	case *keyPath != "":
		key, err := loadKey(*keyPath)
		if err != nil {
			return err
		}
		der, err := crx.PublicKeyDER(key)
		if err != nil {
			return err
		}
		fmt.Println(crx.ID(der))
	case *manifest != "":
		raw, err := os.ReadFile(*manifest)
		if err != nil {
			return err
		}
		var m crx.Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return err
		}
		if m.Key == "" {
			return errors.New("the manifest has no key")
		}
		got, err := crx.IDFromManifestKey(m.Key)
		if err != nil {
			return err
		}
		fmt.Println(got)
	case *crxPath != "":
		b, err := os.ReadFile(*crxPath)
		if err != nil {
			return err
		}
		p, err := crx.Parse(b)
		if err != nil {
			return err
		}
		fmt.Println(p.ID)
	default:
		return errors.New("id needs -key, -manifest or -crx")
	}
	return nil
}

func pubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	keyPath := fs.String("key", "", "PEM RSA private key")
	_ = fs.Parse(args)
	key, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	der, err := crx.PublicKeyDER(key)
	if err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(der))
	return nil
}

func genkey(args []string) error {
	fs := flag.NewFlagSet("genkey", flag.ExitOnError)
	out := fs.String("out", "", "where to write the PEM key (created 0600, never overwritten)")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("genkey needs -out")
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// setManifestKey points manifest.json's key at key's public half, keeping
// everything else in the file as it was.
func setManifestKey(path string, key *crx.PrivateKey) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	der, err := crx.PublicKeyDER(key)
	if err != nil {
		return err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	m["key"], _ = json.Marshal(base64.StdEncoding.EncodeToString(der))
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0o644) // #nosec G306 -- a public extension manifest
}

// checkManifestFiles refuses to pack an extension whose manifest names a
// file that is not in the package. Chrome refuses to load one -- a missing
// icon is enough -- and it would do so on every machine the policy reaches.
func checkManifestFiles(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	var m struct {
		Background struct {
			ServiceWorker string `json:"service_worker"`
		} `json:"background"`
		ContentScripts []struct {
			JS  []string `json:"js"`
			CSS []string `json:"css"`
		} `json:"content_scripts"`
		Icons map[string]string `json:"icons"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("manifest.json: %w", err)
	}
	var names []string
	if m.Background.ServiceWorker != "" {
		names = append(names, m.Background.ServiceWorker)
	}
	for _, c := range m.ContentScripts {
		names = append(names, c.JS...)
		names = append(names, c.CSS...)
	}
	for _, v := range m.Icons {
		names = append(names, v)
	}
	for _, n := range names {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(n))); err != nil {
			return fmt.Errorf("manifest.json names %s, which is not in %s", n, dir)
		}
	}
	return nil
}
