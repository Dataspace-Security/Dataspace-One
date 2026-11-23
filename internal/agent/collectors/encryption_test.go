package collectors

import (
	"strings"
	"testing"
)

func want(t *testing.T, name string, got *bool, w *bool) {
	t.Helper()
	switch {
	case w == nil && got != nil:
		t.Errorf("%s: got %v, want unknown", name, *got)
	case w != nil && got == nil:
		t.Errorf("%s: got unknown, want %v", name, *w)
	case w != nil && *got != *w:
		t.Errorf("%s: got %v, want %v", name, *got, *w)
	}
}

var (
	yes = func() *bool { b := true; return &b }()
	no  = func() *bool { b := false; return &b }()
)

// Shapes of `Get-CimInstance ... Win32_EncryptableVolume | Select-Object
// ProtectionStatus,ConversionStatus | ConvertTo-Json -Compress`.
func TestParseBitLockerCIM(t *testing.T) {
	cases := []struct {
		name, out string
		want      *bool
	}{
		{"BitLocker To Go, fully encrypted, protection on", `{"ProtectionStatus":1,"ConversionStatus":1}`, yes},
		{"locked (protection unknown)", `{"ProtectionStatus":2,"ConversionStatus":1}`, yes},
		{"never encrypted", `{"ProtectionStatus":0,"ConversionStatus":0}`, no},
		{"protection suspended: key in the clear", `{"ProtectionStatus":0,"ConversionStatus":1}`, no},
		{"encryption in progress", `{"ProtectionStatus":0,"ConversionStatus":2}`, no},
		{"decryption paused", `{"ProtectionStatus":0,"ConversionStatus":5}`, no},
		{"pretty-printed, trailing newline", "{\r\n    \"ProtectionStatus\":  1,\r\n    \"ConversionStatus\":  1\r\n}\r\n", yes},
		{"single-element array", `[{"ProtectionStatus":1,"ConversionStatus":1}]`, yes},
		{"two volumes for one letter", `[{"ProtectionStatus":1,"ConversionStatus":1},{"ProtectionStatus":0,"ConversionStatus":0}]`, nil},
		{"no such volume (empty output)", "", nil},
		{"missing field", `{"ProtectionStatus":1}`, nil},
		{"unknown conversion status", `{"ProtectionStatus":1,"ConversionStatus":9}`, nil},
		{"an error message", "Get-CimInstance : Access denied", nil},
	}
	for _, c := range cases {
		want(t, c.name, ParseBitLockerCIM([]byte(c.out)), c.want)
	}
}

func TestBitLockerQueryOnlyTakesADriveLetter(t *testing.T) {
	script, ok := BitLockerQuery("e:")
	if !ok || !strings.Contains(script, `DriveLetter='E:'`) {
		t.Fatalf("e: -> %q, %v", script, ok)
	}
	for _, bad := range []string{"", "E", "E:\\", "EE:", "E:'; Remove-Item C:\\ -Recurse; '", `\\.\E:`} {
		if _, ok := BitLockerQuery(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Modelled on `diskutil info -plist /Volumes/<name>` for an external APFS
// volume formatted "APFS (Encrypted)", trimmed to the keys that matter plus a
// nested array the reader must skip.
const diskutilAPFSEncrypted = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>APFSContainerReference</key>
	<string>disk5</string>
	<key>APFSPhysicalStores</key>
	<array>
		<dict>
			<key>APFSPhysicalStore</key>
			<string>disk4s2</string>
			<key>Encryption</key>
			<false/>
		</dict>
	</array>
	<key>BusProtocol</key>
	<string>USB</string>
	<key>DeviceIdentifier</key>
	<string>disk5s1</string>
	<key>Ejectable</key>
	<true/>
	<key>Encryption</key>
	<true/>
	<key>EncryptionThisVolumeProper</key>
	<true/>
	<key>FileVault</key>
	<true/>
	<key>FilesystemType</key>
	<string>apfs</string>
	<key>Internal</key>
	<false/>
	<key>RemovableMedia</key>
	<false/>
	<key>TotalSize</key>
	<integer>61530000000</integer>
</dict>
</plist>
`

func TestParseDiskutilInfo(t *testing.T) {
	enc := ParseDiskutilInfo([]byte(diskutilAPFSEncrypted))
	want(t, "APFS (Encrypted) on USB", enc.Encrypted, yes)
	if enc.BusProtocol != "USB" || !enc.Removable || enc.Internal || enc.FilesystemType != "apfs" {
		t.Errorf("APFS (Encrypted): %+v", enc)
	}

	plain := strings.NewReplacer(
		"<key>Encryption</key>\n\t<true/>", "<key>Encryption</key>\n\t<false/>",
		"<key>EncryptionThisVolumeProper</key>\n\t<true/>", "<key>EncryptionThisVolumeProper</key>\n\t<false/>",
		"<key>FileVault</key>\n\t<true/>", "<key>FileVault</key>\n\t<false/>",
	).Replace(diskutilAPFSEncrypted)
	want(t, "plain APFS", ParseDiskutilInfo([]byte(plain)).Encrypted, no)

	// A nested store's Encryption=false must not be read as the volume's.
	nestedOnly := strings.NewReplacer(
		"<key>Encryption</key>\n\t<true/>", "",
		"<key>EncryptionThisVolumeProper</key>\n\t<true/>", "",
		"<key>FileVault</key>\n\t<true/>", "",
	).Replace(diskutilAPFSEncrypted)
	want(t, "APFS with no encryption keys", ParseDiskutilInfo([]byte(nestedOnly)).Encrypted, nil)

	exfat := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>
<key>BusProtocol</key><string>USB</string>
<key>FilesystemType</key><string>exfat</string>
<key>RemovableMedia</key><true/>
</dict></plist>`
	got := ParseDiskutilInfo([]byte(exfat))
	want(t, "exFAT stick", got.Encrypted, no)
	if !got.Removable {
		t.Error("exFAT stick not removable")
	}

	want(t, "not a plist", ParseDiskutilInfo([]byte("Could not find disk: /Volumes/X")).Encrypted, nil)
	want(t, "empty", ParseDiskutilInfo(nil).Encrypted, nil)
}
