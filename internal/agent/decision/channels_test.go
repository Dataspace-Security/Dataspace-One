package decision

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/extract"
	"github.com/dataspace-security/dssone/internal/policy"
)

// A scanned image is read when tesseract is there (a stand-in here), and
// skipped, as it always was, when it is not.
func TestAScannedImageIsReadWithOCR(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the tesseract stand-in is a shell script")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "tesseract")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho 'Income Tax PAN ABCPE1234F'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	scan := filepath.Join(dir, "scan.png")
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)...)
	if err := os.WriteFile(scan, png, 0o600); err != nil {
		t.Fatal(err)
	}
	b := &policy.Bundle{Version: 1, DefaultVerdict: policy.Log, Policies: []policy.Policy{{
		ID: "pan", Version: 1, Name: "PAN off USB", Enabled: true,
		Match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{Data: &policy.DataCondition{Detector: "pan"}},
		}},
		Action: policy.Action{Verdict: policy.Block},
	}}}
	obs := collector.Observation{Channel: collector.ChannelUSB, Operation: collector.OpCreate,
		Object: collector.Object{Path: scan, Size: int64(len(png))}, Destination: collector.Destination{Kind: "removable"}}

	with := New(staticBundle{b}, Options{DeviceID: "d", Enforce: true, OCR: extract.NewOCR(fake)})
	got, err := with.Evaluate(obs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != policy.Block {
		t.Errorf("with OCR: verdict %q", got.Verdict)
	}

	without := New(staticBundle{b}, Options{DeviceID: "d", Enforce: true})
	if got, _ := without.Evaluate(obs); got.Verdict == policy.Block || got.Inspected {
		t.Errorf("without OCR: verdict %q inspected %v", got.Verdict, got.Inspected)
	}
}

func TestAnImageOverTheCapSaysItWasNotRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the tesseract stand-in is a shell script")
	}
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	fake := filepath.Join(dir, "tesseract")
	script := "#!/bin/sh\ntouch \"" + ran + "\"\necho 'Income Tax PAN ABCPE1234F'\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	png := append([]byte("\x89PNG\r\n\x1a\nPAN ABCPE1234F"), bytes.Repeat([]byte{0}, 200)...)
	scan := filepath.Join(dir, "scan.png")
	if err := os.WriteFile(scan, png, 0o600); err != nil {
		t.Fatal(err)
	}
	b := &policy.Bundle{Version: 1, DefaultVerdict: policy.Log, Policies: []policy.Policy{{
		ID: "pan", Version: 1, Name: "PAN off USB", Enabled: true,
		Match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{Data: &policy.DataCondition{Detector: "pan"}},
		}},
		Action: policy.Action{Verdict: policy.Block},
	}}}
	obs := collector.Observation{Channel: collector.ChannelUSB, Operation: collector.OpCreate,
		Object: collector.Object{Path: scan, Size: int64(len(png))}, Destination: collector.Destination{Kind: "removable"}}
	loop := New(staticBundle{b}, Options{DeviceID: "d", Enforce: true, MaxInspectBytes: 32, OCR: extract.NewOCR(fake)})
	got, err := loop.Evaluate(obs)
	if err != nil {
		t.Fatal(err)
	}
	if got.Event.Object.DetectedType != extract.ImageNotRead {
		t.Fatalf("detected type = %q", got.Event.Object.DetectedType)
	}
	if got.Verdict == policy.Block {
		t.Fatal("the unread image matched a detector")
	}
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Fatal("tesseract was run on an image over the cap")
	}
}

// An email is classified by its recipients against the bundle's corporate
// domains: an "external recipient" rule fires on a message with one outside
// recipient and not on one that stays inside.
func TestAnExternalRecipientRuleFiresOnRecipients(t *testing.T) {
	loop := New(staticBundle{&policy.Bundle{Version: 1, DefaultVerdict: policy.Log,
		CorporateDomains: []string{"bank.example"},
		Policies: []policy.Policy{{
			ID: "ext", Version: 1, Name: "PAN to outside recipients", Enabled: true,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.Email}},
				{Destination: &policy.DestinationSel{Kinds: []string{"external"}}},
				{Data: &policy.DataCondition{Detector: "pan"}},
			}},
			Action: policy.Action{Verdict: policy.Block},
		}}}}, Options{DeviceID: "dev-1", Enforce: true, Now: func() time.Time { return time.Now().UTC() }})

	body := []byte("Please process PAN ABCPE1234F for the customer.")
	send := func(recipients ...string) Result {
		t.Helper()
		got, err := loop.Evaluate(collector.Observation{
			Channel: collector.ChannelEmail, Operation: collector.OpSend, Inline: body,
			Destination: collector.Destination{Kind: "external", Domain: "mail.google.com",
				AccountDomain: "bank.example", Recipients: recipients},
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	got := send("bank.example", "partner.example")
	if got.Verdict != policy.Block {
		t.Errorf("outside recipient: verdict %q", got.Verdict)
	}
	if got.Event.Destination.Kind != "external" || got.Event.Destination.Domain != "partner.example" {
		t.Errorf("event destination = %+v", got.Event.Destination)
	}
	if got := send("bank.example", "ops.bank.example"); got.Verdict != policy.Log || got.Event.Destination.Kind != "internal" {
		t.Errorf("inside recipients: verdict %q kind %q", got.Verdict, got.Event.Destination.Kind)
	}
}

// A collector that knows the account kind from the sync client's own
// configuration is believed when nothing better is known, and corrected by
// the corporate domains when they say something.
func TestACollectorsAccountKindStandsUntilTheDomainsSaySomething(t *testing.T) {
	obs := collector.Observation{Channel: collector.ChannelCloudSync, Object: collector.Object{Path: "x"},
		Destination: collector.Destination{Kind: "external", Account: policy.AccountCorporate}}
	if got := enrich(&policy.Bundle{}, obs).Destination.Account; got != policy.AccountCorporate {
		t.Errorf("no hints: account %q, want the collector's", got)
	}
	obs.Destination.AccountDomain = "other.example"
	b := &policy.Bundle{CorporateDomains: []string{"bank.example"}}
	if got := enrich(b, obs).Destination.Account; got != policy.AccountPersonal {
		t.Errorf("another organisation's business account: %q, want personal", got)
	}
}
