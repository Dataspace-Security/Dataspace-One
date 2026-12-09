// Package threatmodel turns docs/THREAT_MODEL.md into structured blocks for
// the console's read-only page. The document is the source of truth, kept
// current in pull requests (the threat-model check in security.yml); the
// console renders these blocks itself rather than HTML, so nothing in the file
// can become markup in the browser.
//
// Only the subset the document uses is read: headings, paragraphs, pipe
// tables, "- " lists and fenced code. Inline markup (`code`, **bold**,
// [links](...)) is left in the text for the console to render.
package threatmodel

import (
	"strings"

	"github.com/dataspace-security/dssone/docs"
)

// Block is one piece of the document.
type Block struct {
	Kind string `json:"kind"` // heading, paragraph, table, list, code
	// heading
	Level int    `json:"level,omitempty"`
	Text  string `json:"text,omitempty"`
	ID    string `json:"id,omitempty"`
	// table
	Header []string   `json:"header,omitempty"`
	Rows   [][]string `json:"rows,omitempty"`
	// list
	Items []string `json:"items,omitempty"`
}

// Document is the parsed threat model.
type Document struct {
	Title  string  `json:"title"`
	Blocks []Block `json:"blocks"`
}

// Current is the threat model this server was built with.
func Current() Document { return Parse(docs.ThreatModelMD) }

// Parse reads the document's markdown subset.
func Parse(md string) Document {
	var d Document
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	var para []string
	flush := func() {
		if len(para) > 0 {
			d.Blocks = append(d.Blocks, Block{Kind: "paragraph", Text: strings.Join(para, " ")})
			para = nil
		}
	}
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trim := strings.TrimSpace(line)
		switch {
		case trim == "":
			flush()
		case strings.HasPrefix(trim, "```"):
			flush()
			var code []string
			for i++; i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "```"); i++ {
				code = append(code, lines[i])
			}
			d.Blocks = append(d.Blocks, Block{Kind: "code", Text: strings.Join(code, "\n")})
		case strings.HasPrefix(trim, "#"):
			flush()
			level := len(trim) - len(strings.TrimLeft(trim, "#"))
			text := strings.TrimSpace(trim[level:])
			if level == 1 && d.Title == "" {
				d.Title = text
				continue
			}
			d.Blocks = append(d.Blocks, Block{Kind: "heading", Level: level, Text: text, ID: slug(text)})
		case strings.HasPrefix(trim, "|"):
			flush()
			var t Block
			t.Kind = "table"
			for ; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
				cells := splitRow(strings.TrimSpace(lines[i]))
				if isRule(cells) {
					continue
				}
				if t.Header == nil {
					t.Header = cells
				} else {
					t.Rows = append(t.Rows, pad(cells, len(t.Header)))
				}
			}
			i--
			d.Blocks = append(d.Blocks, t)
		case strings.HasPrefix(trim, "- "):
			flush()
			var items []string
			for ; i < len(lines); i++ {
				l := strings.TrimSpace(lines[i])
				if strings.HasPrefix(l, "- ") {
					items = append(items, strings.TrimSpace(l[2:]))
				} else if l != "" && len(items) > 0 && strings.HasPrefix(lines[i], " ") {
					items[len(items)-1] += " " + l
				} else {
					break
				}
			}
			i--
			d.Blocks = append(d.Blocks, Block{Kind: "list", Items: items})
		default:
			para = append(para, trim)
		}
	}
	flush()
	return d
}

// splitRow splits "| a | b |" into cells. A pipe inside `code` belongs to
// the cell.
func splitRow(row string) []string {
	row = strings.TrimSuffix(strings.TrimPrefix(row, "|"), "|")
	var cells []string
	var cur strings.Builder
	inCode := false
	for _, r := range row {
		switch {
		case r == '`':
			inCode = !inCode
			cur.WriteRune(r)
		case r == '|' && !inCode:
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	return append(cells, strings.TrimSpace(cur.String()))
}

func isRule(cells []string) bool {
	for _, c := range cells {
		if strings.Trim(c, "-: ") != "" {
			return false
		}
	}
	return true
}

func pad(cells []string, n int) []string {
	for len(cells) < n {
		cells = append(cells, "")
	}
	return cells[:n]
}

// slug is a heading's anchor: lower case, letters and digits joined by
// hyphens.
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}
