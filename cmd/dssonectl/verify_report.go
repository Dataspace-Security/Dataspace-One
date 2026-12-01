package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/pki"
)

// verify-report (G-83): check a downloaded report pack against the
// deployment's public signing key, entirely offline.
//
// A pack is a document that leaves the product -- emailed to a regulator,
// downloaded to an auditor's machine. Its signature (the X-Report-Pack-
// Signature response header, or the one the console prints with the pack)
// is an Ed25519 signature of the deployment patch-signing key over the
// exact file bytes, and the key is the one the fleet already pins to
// verify patch bundles. So the check is: does the signature verify under
// the public key, and does the key match the id the pack says it was
// signed with? Yes to both and the file is exactly the one that deployment
// generated; anything else (a swapped, edited, or re-generated file)
// fails the signature.

// verifyReportOutcome is the result of one offline check, as the report
// prints it. Unsigned is a third state, deliberately distinct from
// Failed: a pack that predates signing, or comes from a deployment whose
// key is not loaded, is not a failure -- it simply cannot be checked, and
// the exit code reflects that (success with a note, not 1).
type verifyReportOutcome struct {
	FileSHA256 string
	Verified   bool
	Unsigned   bool
	// KeyIDMatched is set when -key-id was given and checked; KeyIDMismatch
	// reports a failure.
	KeyIDChecked   bool
	KeyIDMismatch  bool
	SignatureError error
}

// checkPackSignature is the whole verify-report check, in-process and
// therefore testable: the file bytes are signed under pub, the signature
// is the base64 of that (empty means none was supplied), and wantKeyID,
// when non-empty, must equal the id of pub.
func checkPackSignature(pub []byte, packBytes []byte, sigBase64 string, wantKeyID string) (verifyReportOutcome, error) {
	out := verifyReportOutcome{FileSHA256: sha256Hex(packBytes)}
	if sigBase64 == "" {
		out.Unsigned = true
		return out, nil
	}
	rawSig, err := base64.StdEncoding.DecodeString(sigBase64)
	if err != nil {
		return out, fmt.Errorf("signature is not base64: %w", err)
	}
	if err := pki.Verify(pub, packBytes, rawSig); err != nil {
		out.SignatureError = err
		return out, nil
	}
	out.Verified = true
	if wantKeyID != "" {
		out.KeyIDChecked = true
		if manifest.KeyID(pub) != wantKeyID {
			out.KeyIDMismatch = true
		}
	}
	return out, nil
}

// runVerifyReport is `dssonectl verify-report`:
//
//	dssonectl verify-report -file pack.pdf -key <public key file> [-sig <base64>] [-key-id ed25519:...]
//
// -file is the downloaded pack (PDF or CSV-ZIP); -key is the deployment's
// public key, PEM or a raw base64 file from GET /api/v1/report-packs/
// signing-key (or a file the console shows); -sig is the pack's base64
// signature, typed in or read from a file named "@<path>" in a response
// header dump; -key-id, when given, must equal the id the signature was
// recorded under, so a key rotation cannot pass an old pack under a new
// key's id. An unsigned pack (no -sig) is reported, never passed.
func runVerifyReport(args []string) error {
	fs := flag.NewFlagSet("verify-report", flag.ExitOnError)
	file := fs.String("file", "", "the downloaded report pack file (required)")
	key := fs.String("key", "", "public key file: PEM, or raw base64 from the signing-key endpoint (required)")
	sig := fs.String("sig", "", "the pack's base64 signature; @<path> reads it from a file")
	keyID := fs.String("key-id", "", "expected signer key id, e.g. ed25519:3f7a... (optional, checked when given)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *file == "" || *key == "" {
		return fmt.Errorf("-file and -key are required")
	}

	pub, err := manifest.LoadPublic(*key)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	packBytes, err := os.ReadFile(*file)
	if err != nil {
		return fmt.Errorf("file: %w", err)
	}
	sigSource := *sig
	if len(sigSource) > 1 && sigSource[0] == '@' {
		b, err := os.ReadFile(sigSource[1:])
		if err != nil {
			return fmt.Errorf("signature: %w", err)
		}
		sigSource = string(b)
	}
	out, err := checkPackSignature(pub, packBytes, sigSource, *keyID)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(packBytes)
	fmt.Printf("file:     %s\nbytes:    %d\nsha256:   %s\n", *file, len(packBytes), hex.EncodeToString(sum[:]))

	switch {
	case out.Unsigned:
		// An unsigned pack is a fact, not a failure: it predates signing or
		// comes from a deployment whose key is not loaded. Say so and stop
		// at "not verifiable", which is different from "verified".
		fmt.Println("signature: none supplied; this pack cannot be checked (it is not marked failed)")
		return nil
	case out.SignatureError != nil:
		fmt.Printf("signature: FAILED (%v)\n", out.SignatureError)
		return fmt.Errorf("signature check failed")
	}
	fmt.Println("signature: OK (the file's bytes are exactly what the key signed)")
	if out.KeyIDChecked {
		if out.KeyIDMismatch {
			fmt.Printf("key id:   FAILED -- this public key is %s, the pack says %s; the pack was not signed with the expected key\n",
				manifest.KeyID(pub), *keyID)
			return fmt.Errorf("key id mismatch")
		}
		fmt.Printf("key id:   OK (%s)\n", manifest.KeyID(pub))
	}
	return nil
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
