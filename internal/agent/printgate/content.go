package printgate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

var (
	pdfPage   = regexp.MustCompile(`/Type\s*/Page[^s]`)
	psPages   = regexp.MustCompile(`(?m)^%%Pages:\s*(\d+)`)
	psPageTag = []byte("\n%%Page:")
)

// CountPages counts a spool file's pages where its format says: a PDF's
// page objects, a PostScript file's %%Pages comment (or its %%Page
// markers). 0 when it cannot tell -- an EMF or raw printer-language spool
// file -- and a page rule then does not fire on the job.
func CountPages(data []byte) int {
	switch {
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return len(pdfPage.FindAllIndex(data, -1))
	case bytes.HasPrefix(data, []byte("%!")):
		if m := psPages.FindSubmatch(data); m != nil {
			if n, err := strconv.Atoi(string(m[1])); err == nil && n > 0 {
				return n
			}
		}
		return bytes.Count(data, psPageTag)
	}
	return 0
}

// isEMFSpool reports a Windows EMF spool file (the "NT EMF" data type):
// it starts with the spool header record, type 0x00010000.
func isEMFSpool(data []byte) bool {
	return len(data) >= 8 && bytes.Equal(data[:4], []byte{0x00, 0x00, 0x01, 0x00})
}

// SpoolText is what the decision loop inspects for a job's spool file. PDF,
// PostScript, XPS and plain text go as they are (the loop reads each its
// own way). A Windows EMF spool file is drawing records; the text it draws
// is carried as UTF-16 in its text-out records, so the runs of printable
// UTF-16 are pulled out and passed as text. Nil stays nil.
func SpoolText(data []byte) []byte {
	if !isEMFSpool(data) {
		return data
	}
	var out strings.Builder
	var run []uint16
	flush := func() {
		if len(run) >= 3 {
			out.WriteString(string(utf16.Decode(run)))
			out.WriteByte(' ')
		}
		run = run[:0]
	}
	for i := 0; i+1 < len(data); i += 2 {
		c := uint16(data[i]) | uint16(data[i+1])<<8
		if c == '\t' || c == ' ' || (c > ' ' && c < 0x7f) || (c >= 0xa0 && c < 0xd800) || (c >= 0xe000 && c < 0xfffe) {
			run = append(run, c)
			continue
		}
		flush()
	}
	flush()
	return []byte(out.String())
}

// MarkLine is the watermark: who printed, on which device, when.
func MarkLine(user, device string, at time.Time) string {
	parts := []string{}
	for _, p := range []string{strings.TrimSpace(user), strings.TrimSpace(device)} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	parts = append(parts, at.Format("2006-01-02 15:04 MST"))
	return strings.Join(parts, " · ")
}

// psEscape makes s a PostScript string literal's contents, ASCII only (the
// standard fonts have no glyphs for the rest).
func psEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '·':
			b.WriteString("-")
		case r < 0x20 || r > 0x7e:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// StampPostScript returns ps with every page drawing line in small grey
// type at the bottom: showpage is redefined, right after the header line,
// to draw the line first. A document that redefines showpage itself, or
// replaces the whole graphics state per page, can lose the stamp: this is
// the classic overlay and works for the PostScript desktop applications
// and CUPS's own filters produce.
func StampPostScript(ps []byte, line string) ([]byte, error) {
	if !bytes.HasPrefix(ps, []byte("%!")) {
		return nil, errors.New("printgate: not PostScript")
	}
	nl := bytes.IndexByte(ps, '\n')
	if nl < 0 {
		return nil, errors.New("printgate: PostScript with no header line")
	}
	overlay := "userdict begin /dssone_showpage /showpage load def\n" +
		"/showpage { gsave initmatrix /Helvetica findfont 8 scalefont setfont 0.45 setgray " +
		"24 14 moveto (" + psEscape(line) + ") show grestore dssone_showpage } bind def end\n"
	out := make([]byte, 0, len(ps)+len(overlay))
	out = append(out, ps[:nl+1]...)
	out = append(out, overlay...)
	out = append(out, ps[nl+1:]...)
	return out, nil
}

// StampSpoolFile draws line on a held job's spool file where its format
// allows: PostScript (every page) and plain text (a first line). Anything
// else -- PDF, EMF, a printer language -- is left alone and reported as not
// stamped. The file is replaced in place, keeping its owner and mode, so
// the spooler prints the stamped copy.
func StampSpoolFile(path, format, line string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	data, err := readBounded(path, 512<<20)
	if err != nil {
		return err
	}
	var out []byte
	switch {
	case bytes.HasPrefix(data, []byte("%!")):
		out, err = StampPostScript(data, line)
	case strings.HasPrefix(format, "text/plain") && !bytes.HasPrefix(data, []byte("%PDF")):
		out = append([]byte(line+"\n\n"), data...)
	default:
		return errors.New("printgate: this spool format cannot be stamped")
	}
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".dssone")
	if err := os.WriteFile(tmp, out, fi.Mode().Perm()); err != nil {
		return err
	}
	keepOwner(tmp, fi)
	return os.Rename(tmp, path)
}

// VirtualWindows reports a Windows queue that writes a file: its port or
// driver says so (Microsoft Print to PDF, the XPS Document Writer, a FILE:
// or prompt-for-a-name port, OneNote).
func VirtualWindows(port, driver string) bool {
	p := strings.ToUpper(strings.TrimSpace(port))
	switch {
	case p == "PORTPROMPT:", p == "FILE:", p == "XPSPORT:", p == "NUL:", strings.HasSuffix(p, ".PDF"), strings.HasSuffix(p, ".XPS"):
		return true
	}
	d := strings.ToLower(driver)
	for _, s := range []string{"print to pdf", "xps document writer", "onenote", "pdf printer", "pdf writer", "pdf creator", "pdfcreator"} {
		if strings.Contains(d, s) {
			return true
		}
	}
	return false
}

// VirtualCUPS reports a CUPS queue that writes a file: CUPS-PDF and its
// kind (device URI cups-pdf:, pdf:, file:), or a model that says PDF.
func VirtualCUPS(deviceURI, model string) bool {
	u := strings.ToLower(deviceURI)
	for _, s := range []string{"cups-pdf:", "pdf:", "file:", "pdfwriter:", "cups-brf:"} {
		if strings.HasPrefix(u, s) {
			return true
		}
	}
	m := strings.ToLower(model)
	return strings.Contains(m, "pdf printer") || strings.Contains(m, "generic pdf") || strings.Contains(m, "cups-pdf")
}

// FindOutput looks for the file a virtual queue wrote: the newest file with
// one of exts in dirs (and one level below), modified at or after since.
// Empty when there is none. The produced file's name is not reported by
// any spooler (Print to PDF asks the person for it), so the person's usual
// folders are what is looked in.
func FindOutput(dirs []string, since time.Time, exts []string) string {
	best, bestAt := "", time.Time{}
	consider := func(p string, fi os.FileInfo) {
		if !fi.Mode().IsRegular() || fi.ModTime().Before(since) {
			return
		}
		ext := strings.ToLower(filepath.Ext(p))
		for _, e := range exts {
			if ext == e && fi.ModTime().After(bestAt) {
				best, bestAt = p, fi.ModTime()
			}
		}
	}
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			p := filepath.Join(d, e.Name())
			fi, err := e.Info()
			if err != nil {
				continue
			}
			if fi.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				if sub, err := os.ReadDir(p); err == nil && len(sub) < 2000 {
					for _, s := range sub {
						if sfi, err := s.Info(); err == nil {
							consider(filepath.Join(p, s.Name()), sfi)
						}
					}
				}
				continue
			}
			consider(p, fi)
		}
	}
	return best
}
