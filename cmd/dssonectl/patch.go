package main

// The patch-bundle side of dssonectl, folded out of the retired cmd/pmctl
// (Phase 6). dssonectl is now the only patch CLI; there is no standalone
// pmctl. Four verbs survive as `dssonectl patch <sub>`:
//
//	keygen   mint an Ed25519 signing keypair
//	build    sign a spec.json into a .pmb patch bundle
//	inspect  verify + dump a .pmb
//	send     hand a bundle to the one-way drop/command transfer adapter, or
//	         upload it to the console intake API (-via api)
//
// The acquisition-zone verbs pmctl also had (auto, intel, msrc,
// catalog-search, fetch, fetch-url, trust, requests, library, retention,
// netpolicy, policy) are NOT folded: they belonged to a connected
// downloader and were deleted with cmd/pmctl. The logic here is a thin CLI
// over internal/patch/bundletool, which uses the untagged internal/patch
// manifest + transfer packages.
//
// build does NOT re-run acquisition-host Authenticode/MSIX re-verification
// (see internal/patch/bundletool/build.go); the .pmb is Ed25519-signed and
// every endpoint re-verifies signature+hash+approval+entitlement before
// install.

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/bundletool"
)

func patchUsage() {
	fmt.Fprint(os.Stderr, `dssonectl patch - signed patch bundles

Usage:
  dssonectl patch keygen  -out <prefix>
                      write <prefix>.key (private, 0600) and <prefix>.pub
  dssonectl patch build   -key <file.key|exec:cmd> [-pub <file.pub>] -spec <spec.json> -out <bundle.pmb>
                      [-source s] [-seq n] [-state f] [-ttl 720h]
  dssonectl patch inspect -bundle <bundle.pmb> [-pub <file.pub>]
  dssonectl patch send    -bundle <bundle.pmb> [-via dropdir|command|api] [-to <dir|console URL>] [-command "cmd {file}"]
                      [-token-file <file>] [-key <file.key|exec:cmd>] [-pub <file.pub>] [-log sent.jsonl] [-timeout 2h]
                      -via api uploads to <console URL>/api/v1/patch/bundles with the API token in
                      -token-file (an admin API key with the patch:intake scope)

spec.json lists the packages; each entry is a manifest package without "file"
but with "path" pointing at the payload file. size and sha256 are computed.
`)
}

func runPatch(args []string) error {
	if len(args) == 0 {
		patchUsage()
		return fmt.Errorf("patch: no subcommand")
	}
	switch args[0] {
	case "keygen":
		return runPatchKeygen(args[1:])
	case "build":
		return runPatchBuild(args[1:])
	case "inspect":
		return runPatchInspect(args[1:])
	case "send":
		return runPatchSend(args[1:])
	case "-h", "--help", "help":
		patchUsage()
		return nil
	default:
		patchUsage()
		return fmt.Errorf("patch: unknown subcommand %q", args[0])
	}
}

func runPatchKeygen(args []string) error {
	fs := flag.NewFlagSet("patch keygen", flag.ExitOnError)
	out := fs.String("out", "bundle", "output path prefix")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*out + ".key"); err == nil {
		return fmt.Errorf("%s.key already exists; refusing to overwrite", *out)
	}
	pubEnc, privEnc, keyID, err := bundletool.GenerateKeypair()
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out+".key", privEnc, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(*out+".pub", pubEnc, 0o644); err != nil {
		return err
	}
	fmt.Printf("key_id: %s\nprivate: %s.key (keep in the acquisition zone / HSM)\npublic:  %s.pub (install on the server and agents)\n", keyID, *out, *out)
	return nil
}

func runPatchBuild(args []string) error {
	fs := flag.NewFlagSet("patch build", flag.ExitOnError)
	keyPath := fs.String("key", "", "private signing key file, or exec:<command> to sign via an HSM tool")
	pubPath := fs.String("pub", "", "public key (required with -key exec:...)")
	specPath := fs.String("spec", "", "package spec JSON")
	out := fs.String("out", "", "output bundle path (.pmb)")
	source := fs.String("source", "acq-zone-1", "source identifier")
	seq := fs.Int64("seq", 0, "sequence number; must be above the recorded one (default: next from the state file)")
	statePath := fs.String("state", ".dssonectl-state.json", "sequence state file (use the same file per source)")
	ttl := fs.Duration("ttl", 30*24*time.Hour, "bundle validity")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *specPath == "" || *out == "" {
		return fmt.Errorf("-key, -spec and -out are required")
	}
	for _, w := range bundletool.SequenceStateWarnings(*statePath, *source) {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	r, err := bundletool.BuildFromSpecFile(bundletool.BuildOpts{
		Key: *keyPath, Pub: *pubPath, Out: *out, Source: *source, Seq: *seq, State: *statePath, TTL: *ttl,
	}, *specPath)
	if err != nil {
		return err
	}
	fmt.Printf("bundle:   %s\nbundle_id: %s\nsource:   %s  sequence: %d (state %s)\npackages: %d\nsha256:   %s\n",
		r.Path, r.BundleID, *source, r.Sequence, *statePath, r.Packages, r.SHA256)
	return nil
}

func runPatchInspect(args []string) error {
	fs := flag.NewFlagSet("patch inspect", flag.ExitOnError)
	bundle := fs.String("bundle", "", "bundle path")
	pubPath := fs.String("pub", "", "public key to verify with (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bundle == "" {
		return fmt.Errorf("-bundle is required")
	}
	res, err := bundletool.Inspect(*bundle, *pubPath)
	if err != nil {
		return err
	}
	res.Fprint(os.Stdout)
	return nil
}

func runPatchSend(args []string) error {
	fs := flag.NewFlagSet("patch send", flag.ExitOnError)
	bundle := fs.String("bundle", "", "bundle path")
	via := fs.String("via", "dropdir", "transfer adapter: dropdir | command | api")
	to := fs.String("to", "", "dropdir: drop directory (transfer boundary); api: console base URL (https://...)")
	command := fs.String("command", "", "command: gateway upload command, {file} is replaced by the path, e.g. \"diodectl push {file}\"")
	timeout := fs.Duration("timeout", bundletool.DefaultSendTimeout, "command: kill the gateway command after this long; api: upload timeout")
	tokenFile := fs.String("token-file", "", "api: file holding the API token (admin API key with the patch:intake scope)")
	keyPath := fs.String("key", "", "sign the transfer receipt with this bundle key (recommended); file or exec:<command>")
	pubPath := fs.String("pub", "", "public key (required with -key exec:...)")
	logPath := fs.String("log", "sent.jsonl", "append receipts to this sender-side log")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bundle == "" {
		return fmt.Errorf("-bundle is required")
	}
	rc, err := bundletool.Send(bundletool.SendOpts{
		Via: *via, To: *to, Command: *command, Timeout: *timeout, Key: *keyPath, Pub: *pubPath, Log: *logPath,
		TokenFile: *tokenFile,
	}, *bundle)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(rc, "", "  ")
	fmt.Println(string(b))
	return nil
}
