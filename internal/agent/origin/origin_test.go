package origin

import (
	"encoding/hex"
	"reflect"
	"testing"
	"unicode/utf16"
)

func TestParseZoneIdentifierAsChromeWritesIt(t *testing.T) {
	data := []byte("[ZoneTransfer]\r\nZoneId=3\r\n" +
		"ReferrerUrl=https://crm.example/reports\r\n" +
		"HostUrl=https://dl.crm.example/export.csv?sig=abc123\r\n")
	got := ParseZoneIdentifier(data)
	want := ZoneInfo{ZoneID: 3, HostURL: "https://dl.crm.example/export.csv?sig=abc123",
		ReferrerURL: "https://crm.example/reports"}
	if got != want {
		t.Errorf("ParseZoneIdentifier = %+v, want %+v", got, want)
	}
}

func TestParseZoneIdentifierToleratesBOMsCaseAndOtherSections(t *testing.T) {
	text := "[Other]\nHostUrl=https://wrong.example/\n[zonetransfer]\nzoneid = 3\nhosturl = https://files.example/a\n"

	// UTF-8 with a byte-order mark, LF line endings, lower-case keys.
	if got := ParseZoneIdentifier(append([]byte{0xEF, 0xBB, 0xBF}, text...)); got.HostURL != "https://files.example/a" || got.ZoneID != 3 {
		t.Errorf("UTF-8 BOM: %+v", got)
	}

	// UTF-16LE, as some writers produce.
	units := utf16.Encode([]rune(text))
	data := []byte{0xFF, 0xFE}
	for _, u := range units {
		data = append(data, byte(u), byte(u>>8))
	}
	if got := ParseZoneIdentifier(data); got.HostURL != "https://files.example/a" {
		t.Errorf("UTF-16LE: %+v", got)
	}
}

func TestParseZoneIdentifierWithOnlyAZone(t *testing.T) {
	// What Windows writes when it knows the zone and nothing else.
	got := ParseZoneIdentifier([]byte("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet\r\n"))
	if got.ZoneID != 3 {
		t.Errorf("ZoneID = %d", got.ZoneID)
	}
	if d := Domains([]string{got.HostURL, got.ReferrerURL}); d != nil {
		t.Errorf("Domains(about:internet) = %v, want none", d)
	}
}

func TestParseZoneIdentifierOfGarbage(t *testing.T) {
	if got := ParseZoneIdentifier([]byte("\x00\x01not ini at all")); got != (ZoneInfo{ZoneID: -1}) {
		t.Errorf("garbage parsed as %+v", got)
	}
}

// Fixtures written by Python's plistlib (FMT_BINARY), the same encoding
// macOS writes kMDItemWhereFroms in.
const (
	whereFromsASCII = "62706c6973743030a201025f102c68747470733a2f2f646c2e63726d2e6578616d706c652f6578706f72742e6373763f7369673d6162633132335f101b68747470733a2f2f63726d2e6578616d706c652f7265706f727473080b3a0000000000000101000000000000000300000000000000000000000000000058"
	whereFromsUTF16 = "62706c6973743030a201026f102100680074007400700073003a002f002f0064006c002e00630072006d002e006500780061006d0070006c0065002f007200e900730075006d00e9002e0070006400665f101468747470733a2f2f63726d2e6578616d706c652f080b500000000000000101000000000000000300000000000000000000000000000067"
	whereFromsDict  = "62706c6973743030d10102516b5176080b0d000000000000010100000000000000030000000000000000000000000000000f"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseWhereFroms(t *testing.T) {
	got, err := ParseWhereFroms(mustHex(t, whereFromsASCII))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"https://dl.crm.example/export.csv?sig=abc123", "https://crm.example/reports"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseWhereFroms = %q, want %q", got, want)
	}
}

func TestParseWhereFromsUTF16String(t *testing.T) {
	got, err := ParseWhereFroms(mustHex(t, whereFromsUTF16))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "https://dl.crm.example/résumé.pdf" {
		t.Errorf("ParseWhereFroms = %q", got)
	}
}

func TestParseWhereFromsRefusesWhatIsNotAnArrayOfStrings(t *testing.T) {
	if _, err := ParseWhereFroms(mustHex(t, whereFromsDict)); err == nil {
		t.Error("a dictionary parsed as an array")
	}
	for name, data := range map[string][]byte{
		"empty":     nil,
		"xml plist": []byte(`<?xml version="1.0"?><plist><array><string>https://x/</string></array></plist>`),
		"truncated": mustHex(t, whereFromsASCII)[:40],
	} {
		if _, err := ParseWhereFroms(data); err == nil {
			t.Errorf("%s: parsed without error", name)
		}
	}
}

func TestParseWhereFromsSurvivesCorruptOffsets(t *testing.T) {
	// Every byte flipped in turn, every value of it: a parser fed a file an
	// attacker wrote must return an error or a result, never panic.
	base := mustHex(t, whereFromsASCII)
	for i := range base {
		for _, v := range []byte{0x00, 0x0F, 0x7F, 0xFF} {
			data := append([]byte(nil), base...)
			data[i] = v
			_, _ = ParseWhereFroms(data)
		}
	}
}

func TestDomains(t *testing.T) {
	got := Domains([]string{
		"https://DL.crm.example:8443/export.csv?sig=secret",
		"https://crm.example/reports",
		"https://dl.crm.example/again",
		"about:internet", "blob:https://x.example/uuid", "data:text/plain,hi", "", "::not a url",
		"ftp://files.example/",
	})
	want := []string{"dl.crm.example", "crm.example"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Domains = %q, want %q", got, want)
	}
}

func TestSourceDomainsOfAMissingFile(t *testing.T) {
	if got := SourceDomains(""); got != nil {
		t.Errorf("SourceDomains(\"\") = %v", got)
	}
	if got := SourceDomains("/nonexistent/file/for/origin/test"); got != nil {
		t.Errorf("SourceDomains(missing) = %v", got)
	}
}
