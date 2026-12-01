package msi

import "strings"

// PackGUID writes a {GUID} in the 32-character form Windows Installer uses
// for registry key names under Installer\UpgradeCodes. UnpackGUID reverses it.
// A value that is not a GUID comes back empty.
func PackGUID(guid string) string {
	g := strings.ToUpper(strings.Trim(strings.TrimSpace(guid), "{}"))
	parts := strings.Split(g, "-")
	if len(parts) != 5 || len(parts[0]) != 8 || len(parts[1]) != 4 || len(parts[2]) != 4 || len(parts[3]) != 4 || len(parts[4]) != 12 {
		return ""
	}
	return reverse(parts[0]) + reverse(parts[1]) + reverse(parts[2]) + reversePairs(parts[3]) + reversePairs(parts[4])
}

// UnpackGUID turns a packed Windows Installer GUID back into {GUID}.
func UnpackGUID(packed string) string {
	p := strings.ToUpper(strings.TrimSpace(packed))
	if len(p) != 32 || strings.IndexFunc(p, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'A' || r > 'F')
	}) >= 0 {
		return ""
	}
	return "{" + reverse(p[0:8]) + "-" + reverse(p[8:12]) + "-" + reverse(p[12:16]) + "-" + reversePairs(p[16:20]) + "-" + reversePairs(p[20:32]) + "}"
}

func reverse(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func reversePairs(s string) string {
	b := []byte(s)
	for i := 0; i+1 < len(b); i += 2 {
		b[i], b[i+1] = b[i+1], b[i]
	}
	return string(b)
}
