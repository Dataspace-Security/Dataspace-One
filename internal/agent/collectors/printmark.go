package collectors

import "strings"

// PrintMark is the line that names who printed and the classification, and
// whether that line was put on the page.
type PrintMark struct {
	Line    string
	Stamped bool
}

// MarkPrint builds that line. Stamped is false unless a print-path plugin
// confirmed the overlay (see MarkPrintResult and internal/agent/printstamp).
func MarkPrint(user, classification string) PrintMark {
	return MarkPrintResult(user, classification, false)
}

// MarkPrintResult is MarkPrint with an explicit stamp outcome. Only pass
// stamped=true when printstamp.Cache.Took reported a successful ACK — a
// failed stamp must not claim a watermark.
func MarkPrintResult(user, classification string, stamped bool) PrintMark {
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
	return PrintMark{Line: line, Stamped: stamped}
}
