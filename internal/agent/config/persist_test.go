package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
)

// Remembering where the agent enrolled.
//
// The address of the control plane was a flag on `enroll` and was then thrown
// away: `run` demanded it again. So a service definition had to carry a second
// copy of the URL, the two could disagree, and the symptom of disagreement is an
// endpoint that starts, talks to nowhere, and looks healthy doing it.

func TestTheEnrolledAddressSurvivesARestart(t *testing.T) {
	dir := t.TempDir()

	saved := config.Default()
	saved.DataDir = dir
	saved.ServerURL = "https://dlp.bank.example:8443"
	if err := config.Save(dir, saved); err != nil {
		t.Fatalf("save: %v", err)
	}

	loaded, err := config.LoadFromDataDir(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if loaded.ServerURL != "https://dlp.bank.example:8443" {
		t.Fatalf("server_url = %q; the agent has forgotten where it enrolled and "+
			"`run` will refuse to start without being told again", loaded.ServerURL)
	}
}

// The token is spent during enrollment and must not survive on disk. It is a
// credential for adding *more* devices to the tenant, sitting on the machine
// most likely to be stolen.
func TestTheEnrollmentTokenIsNotPersisted(t *testing.T) {
	dir := t.TempDir()

	saved := config.Default()
	saved.DataDir = dir
	saved.ServerURL = "https://dlp.bank.example:8443"
	if err := config.Save(dir, saved); err != nil {
		t.Fatalf("save: %v", err)
	}

	body, err := os.ReadFile(config.ConfigPath(dir))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	for _, forbidden := range []string{"dsdlp_ent_", "token"} {
		if strings.Contains(string(body), forbidden) {
			t.Errorf("%q appears in the persisted config:\n%s", forbidden, body)
		}
	}
}

// A never-enrolled agent reports os.ErrNotExist so the caller can say "not
// enrolled" rather than surfacing a path nobody can act on.
func TestAMissingConfigIsDistinguishable(t *testing.T) {
	_, err := config.LoadFromDataDir(t.TempDir())
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v, want something that wraps os.ErrNotExist", err)
	}
}

// Written atomically, like the identity beside it: a half-written config after a
// power loss is an endpoint that will not start.
func TestSaveLeavesNoTemporaryFileBehind(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.ServerURL = "https://dlp.bank.example:8443"
	if err := config.Save(dir, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Errorf("%s was left behind", e.Name())
		}
	}
}

// Owner-only. The config names the control plane and the data directory; on a
// shared machine it is not something the user being watched should be editing.
func TestTheConfigIsNotWorldReadable(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.ServerURL = "https://dlp.bank.example:8443"
	if err := config.Save(dir, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}

	info, err := os.Stat(config.ConfigPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		t.Errorf("mode = %o, want owner-only", mode)
	}
}

// The patch-key rotation sequence is part of the identity: a restart must not
// forget how far the pinned keys have been rotated.
func TestIdentityRoundTripsPatchKeySeq(t *testing.T) {
	dir := t.TempDir()
	id := config.Identity{
		DeviceID:         "dev-1",
		CertificatePEM:   []byte("cert"),
		KeyPEM:           []byte("key"),
		PatchSigningKeys: [][]byte{make([]byte, 32)},
		PatchKeySeq:      3,
	}
	if err := config.SaveIdentity(dir, id); err != nil {
		t.Fatal(err)
	}
	got, err := config.LoadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.PatchKeySeq != 3 || len(got.PatchSigningKeys) != 1 {
		t.Errorf("round trip lost the rotation state: seq=%d keys=%d", got.PatchKeySeq, len(got.PatchSigningKeys))
	}
}

// Without a profile directory there is no per-user location: in particular not
// a shared temp directory, which another user could create first.
func TestUserDataDirIsEmptyWithoutAProfile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Setenv("LOCALAPPDATA", "")
	} else {
		t.Setenv("HOME", "")
		t.Setenv("XDG_CONFIG_HOME", "")
	}
	if got := config.UserDataDir(); got != "" {
		t.Errorf("config.UserDataDir() = %q, want empty", got)
	}
	if config.EnrolledIn("") {
		t.Error("EnrolledIn(\"\") = true")
	}
}

// The system location does not follow HOME, which `sudo` keeps on macOS.
func TestSystemDataDirDoesNotFollowHome(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if strings.HasPrefix(config.SystemDataDir(), os.Getenv("HOME")) {
		t.Errorf("config.SystemDataDir() = %q is under HOME", config.SystemDataDir())
	}
}
