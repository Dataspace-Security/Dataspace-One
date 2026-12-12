package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/enrolcode"
	"github.com/dataspace-security/dssone/internal/installtag"
)

// personalDownload serves GET /dl/<code>/<installer>: one of the packaged
// installers, carrying the workspace's enrolment code so that the person who
// downloads it installs by double-clicking, with nothing to type.
//
//   - The Windows setup (DSSOneSetup-*.exe) is served unchanged, named with
//     the code, so every customer gets the same signed file and it builds
//     reputation with antivirus products. With ?embed=1 the code is stamped
//     into it instead (internal/installtag; the Authenticode signature stays
//     valid), for a device whose download record will not survive.
//   - A .deb has the code added to its contents (installtag.StampDeb), and is
//     named with it too.
//   - A .dmg, .pkg or .rpm (signed over its contents) is served as it is,
//     named with the code; the
//     link itself names the code too, and browsers record it on the file,
//     where the package's install step reads it (`dssone-agent
//     enrol-from-download`).
//
// The code is checked for form only: whether the token behind it is still
// usable is decided when the device enrols, as for every other route in. A
// link is no more of a secret than the code it carries, which the console
// shows to the same administrators.
func personalDownload(root string, packaged map[string]bool) http.HandlerFunc {
	stamping := make(chan struct{}, 4) // at most four ~25 MB copies at once
	return func(w http.ResponseWriter, r *http.Request) {
		if !readOnly(w, r) {
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, "/dl/")
		code, name, ok := strings.Cut(rest, "/")
		if !ok || !installtag.Valid(code) || !packaged[name] || strings.Contains(name, "/") {
			http.NotFound(w, r)
			return
		}
		if _, _, err := enrolcode.Decode(code); err != nil {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Referrer-Policy", "no-referrer")
		path := filepath.Join(root, filepath.FromSlash(name))

		stampDeb := strings.HasSuffix(name, ".deb")
		// The Windows setup is served byte for byte as built unless the
		// caller asks for the code inside it (?embed=1): a file that differs
		// for every download has no reputation, and antivirus products block
		// it as an unknown executable. As served, the setup finds its code
		// in the download record Windows keeps (the link names it) and in
		// the file's name, as the macOS and rpm packages do.
		embed := r.URL.Query().Get("embed") == "1"
		stampExe := embed && strings.HasPrefix(name, "DSSOneSetup-") && strings.HasSuffix(name, ".exe")
		if stampExe || stampDeb {
			select {
			case stamping <- struct{}{}:
				defer func() { <-stamping }()
			default:
				h.Set("Retry-After", "10")
				http.Error(w, "busy; try again in a moment", http.StatusServiceUnavailable)
				return
			}
			exe, err := os.ReadFile(path) // #nosec G703 G304 -- a file named in the installer manifest under the distribution root
			if err != nil {
				http.NotFound(w, r)
				return
			}
			stamp, filename := installtag.Stamp, `DSSOneSetup.exe`
			if stampDeb {
				// The code goes inside the package too, so a renamed or
				// passed-on .deb still enrols (installtag.StampDeb).
				ext := filepath.Ext(name)
				stamp, filename = installtag.StampDeb, strings.TrimSuffix(name, ext)+"_"+code+ext
			}
			out, err := stamp(exe, code)
			if err != nil {
				http.Error(w, "this installer cannot be personalised", http.StatusInternalServerError)
				return
			}
			h.Set("Content-Disposition", `attachment; filename="`+filename+`"`)
			h.Set("Content-Length", strconv.Itoa(len(out)))
			if r.Method != http.MethodHead {
				_, _ = w.Write(out)
			}
			return
		}
		ext := filepath.Ext(name)
		base := strings.TrimSuffix(name, ext)
		h.Set("Content-Disposition", `attachment; filename="`+base+`_`+code+ext+`"`)
		http.ServeFile(w, r, path) // #nosec G703 -- a file named in the installer manifest under the distribution root
	}
}
