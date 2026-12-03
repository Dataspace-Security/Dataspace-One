package mcpname_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/server/mcpname"
)

func TestAProcessFileNameIsKeptAndAPathIsRefused(t *testing.T) {
	got, err := mcpname.Name("server.exe")
	if err != nil || got != "server.exe" {
		t.Fatalf("name = %s (%v)", got, err)
	}
	for _, raw := range []string{"", "/usr/bin/server", `C:\server.exe`, "*", ".."} {
		if _, err := mcpname.Name(raw); err == nil {
			t.Fatalf("%s was accepted", raw)
		}
	}
	if !mcpname.Listed("Server.EXE", []string{"server.exe"}) {
		t.Fatal("case differed and did not match")
	}
	if mcpname.Listed(mcpname.Base(`/opt/bin/other`), []string{"server.exe"}) {
		t.Fatal("a different process matched")
	}
	if mcpname.Listed("", []string{"server.exe"}) {
		t.Fatal("an empty process matched")
	}
}
