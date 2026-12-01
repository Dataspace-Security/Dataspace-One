package acquire

import (
	"context"
	"errors"
	"testing"
)

func TestVerifyMacOSPackageWith(t *testing.T) {
	ctx := context.Background()

	// Non-darwin host returns Unsupported cleanly.
	if r := verifyMacOSPackageWith(ctx, "linux", execHostCommand, "/tmp/app.pkg"); r.Supported {
		t.Fatalf("expected unsupported on linux, got %+v", r)
	}

	// Darwin host with pkgutil + spctl + stapler succeeding.
	okRunner := func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
		switch name {
		case "pkgutil":
			return []byte("1. Developer ID Installer: ACME Corp (TEAM123)\n"), nil
		case "spctl":
			return []byte("source=Notarized Developer ID\norigin=Developer ID Installer: ACME Corp (TEAM123)\n"), nil
		case "xcrun":
			return []byte("The validate action worked!\n"), nil
		}
		return nil, errors.New("unexpected command")
	}
	r := verifyMacOSPackageWith(ctx, "darwin", okRunner, "/tmp/app.pkg")
	if !r.Supported || !r.Signed || !r.Notarized || !r.Valid {
		t.Fatalf("expected valid notarized result, got %+v", r)
	}

	// Un-notarized package must fail Valid.
	noNotary := func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
		switch name {
		case "pkgutil":
			return []byte("1. Developer ID Installer: ACME Corp (TEAM123)\n"), nil
		case "spctl":
			return []byte("accepted\n"), nil
		case "xcrun":
			return nil, errors.New("not stapled")
		}
		return nil, nil
	}
	r2 := verifyMacOSPackageWith(ctx, "darwin", noNotary, "/tmp/app.pkg")
	if r2.Valid || r2.Notarized {
		t.Fatalf("expected Valid=false without notarization, got %+v", r2)
	}
}

func TestVerifyMSIXSignatureWith(t *testing.T) {
	ctx := context.Background()

	if r := verifyMSIXSignatureWith(ctx, "linux", execHostCommand, "C:\\app.msix", nil); r.Supported {
		t.Fatalf("expected unsupported on linux, got %+v", r)
	}

	validJSON := []byte(`{"status":"Valid","subject":"CN=ACME Corp","thumbprint":"AABBCCDD","message":"Signature verified."}`)
	runValid := func(_ context.Context, _ []string, _ string, _ ...string) ([]byte, error) {
		return validJSON, nil
	}
	r := verifyMSIXSignatureWith(ctx, "windows", runValid, "C:\\app.msix", []string{"aabbccdd"})
	if !r.Supported || !r.Signed || !r.Valid || r.Thumbprint != "AABBCCDD" {
		t.Fatalf("expected valid pinned MSIX result, got %+v", r)
	}

	// Pin mismatch fails Valid even when signature itself is Valid.
	mismatch := verifyMSIXSignatureWith(ctx, "windows", runValid, "C:\\app.msix", []string{"11223344"})
	if mismatch.Valid {
		t.Fatalf("expected thumbprint pin mismatch to fail, got %+v", mismatch)
	}
}
