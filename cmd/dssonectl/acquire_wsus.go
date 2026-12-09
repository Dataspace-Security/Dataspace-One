package main

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/intel"
)

// WSUSUpdate holds the parsed metadata for a single WSUS Update element.
type WSUSUpdate struct {
	UpdateID    string `json:"update_id"`
	Title       string `json:"title"`
	KBArticleID string `json:"kb_article_id"`
	Severity    string `json:"severity"`
}

type wsusUpdateXML struct {
	UpdateID        string `xml:"UpdateID"`
	UpdateIDAttr    string `xml:"UpdateID,attr"`
	IDAttr          string `xml:"ID,attr"`
	Title           string `xml:"Title"`
	LocalizedTitle  string `xml:"LocalizedProperties>Title"`
	KBArticleID     string `xml:"KBArticleID"`
	NestedKBArticle string `xml:"KBArticleIDs>KBArticleID"`
	Severity        string `xml:"Severity"`
	SeverityAttr    string `xml:"Severity,attr"`
	MsrcSeverity    string `xml:"MsrcSeverity"`
}

func runAcquireWSUSImport(args []string) error {
	fs := flag.NewFlagSet("acquire wsus-import", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "output parsed updates as JSON")
	outPath := fs.String("out", "", "write a .intel.json snapshot the patch inbox imports into the library")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, `dssonectl acquire wsus-import [-json] [-out file.intel.json] <wsus-export.xml>

Parse a WSUS exported catalog XML file. Without -out, print a summary of
UpdateID, Title, KBArticleID and Severity. With -out, also write an
update-intelligence snapshot. Drop that file in the server inbox; the
watcher stores it as the library of KBs from this export.
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		return errors.New("usage: dssonectl acquire wsus-import [-json] <wsus-export.xml>")
	}

	path := fs.Arg(0)
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open wsus export %q: %w", path, err)
	}
	defer f.Close()

	updates, err := parseWSUSUpdates(f)
	if err != nil {
		return fmt.Errorf("parse wsus export %q: %w", path, err)
	}

	if *outPath != "" {
		if err := writeWSUSIntel(*outPath, updates); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %d update(s) to %s\n", len(updates), *outPath)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(updates)
	}

	printWSUSSummary(os.Stdout, updates)
	return nil
}

// wsusIntel is the inbox shape (IntelSnapshot): a .intel.json with at least
// one windows row is stored by ProcessInboxDir.
type wsusIntel struct {
	Source      string                 `json:"source"`
	Version     int                    `json:"version"`
	GeneratedAt string                 `json:"generated_at"`
	AppsSource  string                 `json:"apps_source"`
	Windows     []intel.WindowsRelease `json:"windows"`
}

func writeWSUSIntel(path string, updates []WSUSUpdate) error {
	doc := wsusIntel{
		Source:      "wsus-export",
		Version:     1,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		AppsSource:  "wsus-export",
		Windows:     wsusWindows(updates),
	}
	if doc.Windows == nil {
		doc.Windows = []intel.WindowsRelease{}
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644) // #nosec G306 -- public update metadata the operator asked for
}

func wsusWindows(updates []WSUSUpdate) []intel.WindowsRelease {
	var out []intel.WindowsRelease
	seen := map[string]bool{}
	for _, u := range updates {
		kb := strings.TrimSpace(u.KBArticleID)
		if kb == "" {
			continue
		}
		if !strings.HasPrefix(strings.ToUpper(kb), "KB") {
			kb = "KB" + kb
		}
		key := strings.ToUpper(kb) + "\n" + u.Title
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, intel.WindowsRelease{
			Product: firstNonEmpty(u.Title, kb),
			Arch:    "x64",
			KB:      kb,
			Title:   u.Title,
		})
	}
	return out
}

func parseWSUSUpdates(r io.Reader) ([]WSUSUpdate, error) {
	dec := xml.NewDecoder(r)
	var updates []WSUSUpdate

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}

		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "Update" {
			continue
		}

		var raw wsusUpdateXML
		if err := dec.DecodeElement(&raw, &se); err != nil {
			return nil, err
		}

		updates = append(updates, WSUSUpdate{
			UpdateID:    firstNonEmpty(raw.UpdateID, raw.UpdateIDAttr, raw.IDAttr),
			Title:       firstNonEmpty(raw.Title, raw.LocalizedTitle),
			KBArticleID: firstNonEmpty(raw.KBArticleID, raw.NestedKBArticle),
			Severity:    firstNonEmpty(raw.Severity, raw.SeverityAttr, raw.MsrcSeverity),
		})
	}

	return updates, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func printWSUSSummary(w io.Writer, updates []WSUSUpdate) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "UPDATE_ID\tKB\tSEVERITY\tTITLE")
	for _, u := range updates {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.UpdateID, u.KBArticleID, u.Severity, u.Title)
	}
	tw.Flush()
	fmt.Fprintf(w, "\nTotal: %d update(s)\n", len(updates))
}
