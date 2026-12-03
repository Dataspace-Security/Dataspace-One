package collectors

import "strings"

// PrintMark is the line that names who printed and the classification, and
// whether that line was put on the page. Stamped is false on every system
// this build runs: the print collector sees the job, not the page.
type PrintMark struct {
	Line    string
	Stamped bool
}

// MarkPrint builds that line. It never reports the page as stamped.
func MarkPrint(user, classification string) PrintMark {
	user = strings.TrimSpace(user)
	classification = strings.TrimSpace(classification)
	var line string
	switch {
	case user != "" && classification != "":
		line = user + " · " + classification
	case user != "":
		line = user
	case classification != "":
		line = classification
	default:
		line = "unidentified"
	}
	return PrintMark{Line: line, Stamped: false}
}
