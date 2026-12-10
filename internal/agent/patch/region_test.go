package agent

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestRegionFillsOnlyWhatTheGrantLacks(t *testing.T) {
	sha := strings.Repeat("A", 64)
	reg := &protocol.DistributionSettings{Region: "ap-south-1", ObjectStoreURL: "https://mumbai.objects.example/pkgs/",
		Relays: []protocol.RegionRelay{{DeviceID: "d1", Address: "10.1.2.3", Port: 8443}, {DeviceID: "d2", Address: "127.0.0.1", Port: 8443}}}
	d := &Downloader{Region: func() *protocol.DistributionSettings { return reg }}

	g := d.withRegion(protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned}, sha)
	if g.MirrorURL != "https://mumbai.objects.example/pkgs/"+strings.ToLower(sha) || len(g.Relays) != 1 || g.Relays[0].URL != "https://10.1.2.3:8443" {
		t.Fatalf("grant = %+v", g)
	}
	// A site mirror and site relays win over the region.
	site := protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned, MirrorURL: "https://site/x",
		Relays: []protocol.RelayEndpoint{{URL: "https://10.9.9.9:1", DeviceID: "s"}}}
	if g := d.withRegion(site, sha); g.MirrorURL != "https://site/x" || len(g.Relays) != 1 || g.Relays[0].DeviceID != "s" {
		t.Fatalf("site grant changed: %+v", g)
	}
	// A vendor-addressed grant gets no region mirror.
	if g := d.withRegion(protocol.PatchDownloadGrant{Mode: protocol.PatchGrantAgent}, sha); g.MirrorURL != "" {
		t.Fatalf("vendor grant got a mirror: %+v", g)
	}
	// No region: nothing changes.
	reg = nil
	if g := d.withRegion(protocol.PatchDownloadGrant{Mode: protocol.PatchGrantPresigned}, sha); g.MirrorURL != "" || len(g.Relays) != 0 {
		t.Fatalf("no region: %+v", g)
	}
}
