package patch

import (
	"context"
	"errors"
	"testing"
)

func TestASingleRolloutIsDownloadedByTheAgent(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.setPackageSource(t, "https://vendor.example/f.msu")
	g, err := f.s.AuthorizeDownload(context.Background(), f.tenant, f.device, f.depID, f.packageI)
	if err != nil {
		t.Fatal(err)
	}
	if g.Mode != GrantAgent || g.URL != "https://vendor.example/f.msu" {
		t.Fatalf("grant = %+v, want the agent to fetch the approved address", g)
	}
	if _, _, _, err := f.s.OpenContent(context.Background(), f.tenant, f.device, f.depID, f.packageI); !errors.Is(err, ErrForbidden) {
		t.Fatalf("stream of an agent download = %v, want forbidden", err)
	}
}

func TestAFleetRolloutKeepsOneServerCopy(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.setPackageSource(t, "https://vendor.example/f.msu")
	f.setRingMode(t, "fleet")
	g, err := f.s.AuthorizeDownload(context.Background(), f.tenant, f.device, f.depID, f.packageI)
	if err != nil {
		t.Fatal(err)
	}
	if g.Mode != GrantStream {
		t.Fatalf("fleet mode = %s, want one streamed server copy", g.Mode)
	}
}
