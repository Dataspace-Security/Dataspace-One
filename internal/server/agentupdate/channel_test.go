package agentupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// A beta build is refused on a stable workspace and starts once the
// workspace is on beta.
func TestBetaReleaseNeedsTheBetaChannel(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "agent-update-channel")
	dist := t.TempDir()
	release(t, dist, "2.0.0-beta.1")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	svc := New(env.DB, NewCatalog(dist), edSigner{priv}, nil)
	if _, err := svc.Start(ctx, tenant.ID, "2.0.0-beta.1", "emergency", nil); !errors.Is(err, ErrBetaOnStable) {
		t.Fatalf("beta on stable = %v, want ErrBetaOnStable", err)
	}
	if err := env.DB.SetReleaseChannel(ctx, tenant.ID, ChannelBeta, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Start(ctx, tenant.ID, "2.0.0-beta.1", "emergency", nil); err != nil {
		t.Fatalf("beta on beta: %v", err)
	}
}

// PRD 31: a release's channel comes from its CHANNEL file, else from a
// pre-release version suffix; anything unclear is beta, so a build reaches
// fewer devices rather than more.
func TestReadChannel(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		file, version, want string
	}{
		{"", "1.4.0", ChannelStable},
		{"", "1.4.0-beta.1", ChannelBeta},
		{"", "1.4.0-rc2", ChannelBeta},
		{"stable\n", "1.4.0-rc2", ChannelStable},
		{"beta", "1.4.0", ChannelBeta},
		{"nightly", "1.4.0", ChannelBeta},
	}
	for i, c := range cases {
		d := filepath.Join(dir, string(rune('a'+i)))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if c.file != "" {
			if err := os.WriteFile(filepath.Join(d, "CHANNEL"), []byte(c.file), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got := readChannel(d, c.version); got != c.want {
			t.Errorf("CHANNEL %q version %q = %s, want %s", c.file, c.version, got, c.want)
		}
	}
}
