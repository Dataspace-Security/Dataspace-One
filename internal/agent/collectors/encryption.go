package collectors

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"regexp"
	"strings"
)

// Reading whether a removable volume is encrypted, per operating system.
//
// No build tag: these are the parsers, and they are tested here against
// fixtures of each system's own output on every machine. The calls that
// produce that output are in bitlocker_windows.go and volcrypt_darwin.go;
// Linux reads sysfs directly (blockdev.go).
//
// Every parser answers true, false or unknown (nil), and unknown is what any
// output it does not recognise produces. A device-control rule that allows
// writes only to encrypted drives treats unknown as not encrypted, so an
// unrecognised answer can make a rule stricter, never looser.

// --- Windows: BitLocker To Go ----------------------------------------------

// bitLockerDriveLetter is what the BitLocker query accepts: one drive letter
// and a colon. It is interpolated into a PowerShell filter, so nothing else
// may reach it.
var bitLockerDriveLetter = regexp.MustCompile(`^[A-Za-z]:$`)

// BitLockerQuery is the PowerShell the Windows collector runs for one drive
// letter: Win32_EncryptableVolume, the WMI class manage-bde itself reads, as
// compact JSON. Numbers, not manage-bde's text, because manage-bde's text is
// translated into the machine's display language and these are not. ok is
// false for anything that is not a drive letter.
func BitLockerQuery(letter string) (script string, ok bool) {
	if !bitLockerDriveLetter.MatchString(letter) {
		return "", false
	}
	return "Get-CimInstance -Namespace root/cimv2/security/microsoftvolumeencryption " +
		"-ClassName Win32_EncryptableVolume -Filter \"DriveLetter='" + strings.ToUpper(letter) + "'\" " +
		"| Select-Object ProtectionStatus,ConversionStatus | ConvertTo-Json -Compress", true
}

// Win32_EncryptableVolume values.
const (
	blProtectionOn      = 1
	blProtectionUnknown = 2 // the volume is locked
	blFullyDecrypted    = 0
	blFullyEncrypted    = 1
)

type bitLockerStatus struct {
	ProtectionStatus *int `json:"ProtectionStatus"`
	ConversionStatus *int `json:"ConversionStatus"`
}

// ParseBitLockerCIM reads BitLockerQuery's output.
//
// Encrypted means fully encrypted with protection on (or locked, which only
// an encrypted volume can be). Fully decrypted is not encrypted. Everything
// in between -- encryption or decryption under way or paused, or protection
// suspended, which leaves the key in the clear on the volume -- is not
// encrypted either: writing to it is writing in the clear, or as good as.
// Empty output (the class lists no such volume) or anything unparseable is
// unknown.
func ParseBitLockerCIM(out []byte) *bool {
	out = bytes.TrimSpace(out)
	if len(out) == 0 {
		return nil
	}
	var st bitLockerStatus
	if out[0] == '[' {
		// ConvertTo-Json writes an array when the filter matched more than
		// one instance. One drive letter is one volume; more is not an
		// answer about this one.
		var many []bitLockerStatus
		if err := json.Unmarshal(out, &many); err != nil || len(many) != 1 {
			return nil
		}
		st = many[0]
	} else if err := json.Unmarshal(out, &st); err != nil {
		return nil
	}
	if st.ConversionStatus == nil || st.ProtectionStatus == nil {
		return nil
	}
	yes, no := true, false
	switch {
	case *st.ConversionStatus == blFullyEncrypted &&
		(*st.ProtectionStatus == blProtectionOn || *st.ProtectionStatus == blProtectionUnknown):
		return &yes
	case *st.ConversionStatus >= blFullyDecrypted && *st.ConversionStatus <= 5:
		return &no
	}
	return nil
}

// --- macOS: diskutil info -plist ---------------------------------------------

// DiskutilInfo is the part of `diskutil info -plist <volume>` this reads.
type DiskutilInfo struct {
	// Encrypted: an APFS volume encrypted on disk (FileVault, Encryption or
	// EncryptionThisVolumeProper), or false for a volume that is plainly
	// not, including a FAT or exFAT stick, which cannot be.
	Encrypted *bool
	// BusProtocol is "USB", "PCI-Express", "SATA" ...
	BusProtocol string
	// Removable is RemovableMedia or Ejectable, Internal the Internal key.
	Removable bool
	Internal  bool
	// FilesystemType is "apfs", "hfs", "msdos", "exfat" ...
	FilesystemType string
}

// ParseDiskutilInfo reads the top-level dictionary of a diskutil plist. A
// document it cannot parse yields a zero DiskutilInfo: encryption unknown.
func ParseDiskutilInfo(plist []byte) DiskutilInfo {
	values, ok := plistTopDict(plist)
	if !ok {
		return DiskutilInfo{}
	}
	var out DiskutilInfo
	str := func(k string) string { s, _ := values[k].(string); return s }
	flag := func(k string) (bool, bool) { b, ok := values[k].(bool); return b, ok }

	out.BusProtocol = str("BusProtocol")
	out.FilesystemType = strings.ToLower(str("FilesystemType"))
	if b, _ := flag("RemovableMedia"); b {
		out.Removable = true
	}
	if b, _ := flag("Ejectable"); b {
		out.Removable = true
	}
	out.Internal, _ = flag("Internal")

	seen := false
	encrypted := false
	for _, k := range []string{"FileVault", "Encryption", "EncryptionThisVolumeProper"} {
		if b, ok := flag(k); ok {
			seen = true
			encrypted = encrypted || b
		}
	}
	switch {
	case seen:
		out.Encrypted = &encrypted
	case out.FilesystemType == "msdos" || out.FilesystemType == "exfat" || out.FilesystemType == "ntfs":
		// Filesystems macOS cannot encrypt: known plain.
		no := false
		out.Encrypted = &no
	}
	return out
}

// plistTopDict decodes the <dict> directly under <plist> into key -> string,
// bool or int64 (as a string), skipping nested arrays and dicts. A small
// reader rather than a dependency: diskutil's plist is flat where it
// matters.
func plistTopDict(doc []byte) (map[string]any, bool) {
	dec := xml.NewDecoder(bytes.NewReader(doc))
	dec.Strict = false
	out := map[string]any{}
	depth := 0
	inTop := false
	var key string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, inTop || len(out) > 0
		}
		if err != nil {
			return nil, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			name := t.Name.Local
			if name == "dict" && depth == 2 {
				inTop = true
				continue
			}
			if !inTop || depth != 3 {
				continue
			}
			switch name {
			case "key":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, false
				}
				depth--
				key = s
			case "string", "integer", "real", "date":
				var s string
				if err := dec.DecodeElement(&s, &t); err != nil {
					return nil, false
				}
				depth--
				if key != "" {
					out[key] = s
				}
				key = ""
			case "true", "false":
				if key != "" {
					out[key] = name == "true"
				}
				key = ""
			default:
				// array, dict, data: not read, and the key is spent.
				key = ""
			}
		case xml.EndElement:
			if t.Name.Local == "dict" && depth == 2 {
				inTop = false
			}
			depth--
		}
	}
}
