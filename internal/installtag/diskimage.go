package installtag

import (
	"regexp"
	"strings"
)

var plistString = regexp.MustCompile(`<key>(image-path|mount-point)</key>\s*<string>([^<]*)</string>`)

// ImageFor reads `hdiutil info -plist` output and returns the disk image
// file mounted at the volume holding path, or "" (macOS: a package opened
// from a mounted .dmg carries no download record itself; the .dmg does).
func ImageFor(hdiutilPlist, path string) string {
	image := ""
	for _, m := range plistString.FindAllStringSubmatch(hdiutilPlist, -1) {
		switch m[1] {
		case "image-path":
			image = unescapeXML(m[2])
		case "mount-point":
			mp := unescapeXML(m[2])
			if image != "" && mp != "" && (path == mp || strings.HasPrefix(path, strings.TrimSuffix(mp, "/")+"/")) {
				return image
			}
		}
	}
	return ""
}

func unescapeXML(s string) string {
	return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'").Replace(s)
}
