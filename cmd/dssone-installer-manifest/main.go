// Command dssone-installer-manifest writes installers.json for an agent
// download directory: every packaged installer in it (MSI, .pkg, .deb, .rpm)
// with its size, version and SHA-256, the apt/yum metadata beside them, and
// whether each is signed.
//
//	dssone-installer-manifest -dir stage/agent -version 0.1.42
//
// "Signed" comes only from SIGNATURES, which the signing steps write after
// their own verification passes, bound to each file by its hash (see package
// internal/installers). Without it every installer is listed as unsigned, and
// this command says so on stderr. Run it after signing and before SHA256SUMS
// is written; the server checks the two agree when it starts.
package main

import (
	"flag"
	"fmt"
	"os"
	"regexp"

	"github.com/dataspace-security/dssone/internal/installers"
)

func main() {
	dir := flag.String("dir", "", "the agent download directory")
	version := flag.String("version", "", "the release version, x.y.z")
	flag.Parse()
	if err := run(*dir, *version); err != nil {
		fmt.Fprintln(os.Stderr, "dssone-installer-manifest:", err)
		os.Exit(1)
	}
}

var versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

func run(dir, version string) error {
	if dir == "" {
		return fmt.Errorf("-dir is required")
	}
	if !versionRe.MatchString(version) {
		return fmt.Errorf("-version must be x.y.z, got %q", version)
	}
	m, err := installers.Build(dir, version)
	if err != nil {
		return err
	}
	if err := installers.Write(dir, m); err != nil {
		return err
	}
	for _, inst := range m.Installers {
		state := "UNSIGNED"
		if inst.Signature.Signed {
			state = "signed (" + inst.Signature.Scheme + ", verified by " + inst.Signature.VerifiedBy + ")"
		}
		fmt.Fprintf(os.Stderr, "  %-44s %10d  %s\n", inst.File, inst.Size, state)
	}
	for _, r := range m.Repositories {
		state := "UNSIGNED"
		if r.Signature.Signed {
			state = "signed (verified by " + r.Signature.VerifiedBy + ")"
		}
		fmt.Fprintf(os.Stderr, "  %s repository (%d files)  %s\n", r.Kind, len(r.Files), state)
	}
	fmt.Fprintf(os.Stderr, "wrote %s/%s: %d installers\n", dir, installers.ManifestName, len(m.Installers))
	return nil
}
