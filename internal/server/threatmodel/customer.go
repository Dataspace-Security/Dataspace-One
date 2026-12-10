package threatmodel

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// ForCustomers is the document as the console shows it to a workspace's
// reviewers. docs/THREAT_MODEL.md is written for engineers: each mitigation
// cites where it lives (a Go file, a function, a table, the migration that
// added it, the PRD section that asked for it) so a code reviewer can check
// it. Those citations mean nothing to a customer and map the code base for
// anyone reading over their shoulder, so this view drops them and words the
// code names that carry meaning ("`ApproveDeployment` refuses ...") in plain
// language, keeping every row's threat, mitigation and residual risk.
//
// tables names the schema's tables and columns (store.SchemaNames), so a table cited in
// the text is recognised as one. The internal document is unchanged.
func ForCustomers(d Document, tables map[string]bool) Document {
	c := cleaner{tables: tables}
	out := Document{Title: c.text(d.Title), Blocks: make([]Block, 0, len(d.Blocks))}
	for _, b := range d.Blocks {
		nb := b
		switch b.Kind {
		case "heading":
			nb.Text = c.text(b.Text)
			nb.ID = slug(nb.Text)
		case "paragraph":
			nb.Text = c.text(b.Text)
			if nb.Text == "" {
				continue
			}
		case "table":
			nb.Header = make([]string, len(b.Header))
			for i, h := range b.Header {
				nb.Header[i] = strings.TrimSuffix(c.text(h), " in code")
			}
			nb.Rows = make([][]string, len(b.Rows))
			for i, row := range b.Rows {
				nb.Rows[i] = make([]string, len(row))
				for j, cell := range row {
					nb.Rows[i][j] = c.text(cell)
				}
			}
		case "list":
			nb.Items = make([]string, 0, len(b.Items))
			for _, it := range b.Items {
				if t := c.text(it); t != "" {
					nb.Items = append(nb.Items, t)
				}
			}
		}
		out.Blocks = append(out.Blocks, nb)
	}
	return out
}

// engineersNotes are the document's words to engineers: that each
// mitigation cites its code (which this view does not keep) and the branch
// it describes.
var engineersNotes = strings.NewReplacer(
	"Each mitigation names where it lives so a reviewer can check it; a gap is called a gap.", "A gap is called a gap.",
	"the shipped code on `main`", "the shipped product",
	"ADRs in `docs/adr/`", "Written design decision records",
)

type cleaner struct {
	tables map[string]bool
}

var (
	codeSpan    = regexp.MustCompile("`([^`]*)`")
	placeholder = regexp.MustCompile("\x01(\\d+)\x02")
	innerParens = regexp.MustCompile(`\(([^()]*)\)`)
	itemSep     = regexp.MustCompile(`\s*[,;]\s+`)

	refPRD       = regexp.MustCompile(`^(?:see |per |cf\. )?(?:PRDs?|ADRs?)\b`)
	refMigration = regexp.MustCompile(`^(?:[Mm]igrations? )?0\d{3}(?:/0\d{3})*(?: rules?)?$`)
	refBare      = regexp.MustCompile(`^\d+$`)
	refLabel     = regexp.MustCompile(`^(?:(?:PRDs?|ADRs?)(?: Part)?(?: [A-Z0-9][\w./]*)*|\d+(?:\.\d+)*)\s*:\s+`)
	refRule      = regexp.MustCompile(`^Rules? \d+$`)
	refNumber    = regexp.MustCompile(`^\d+(?:\.\d+)+$`)
	fillerWords  = regexp.MustCompile(`(?i)\b(?:see|and|or|also|in|the|for|via|by|cf)\b|[,;:/]`)

	migrationWord = regexp.MustCompile(`\b([Mm])igration 0\d{3}\b`)
	checkIn       = regexp.MustCompile(`\bin 0\d{3}\b`)
	leadingMig    = regexp.MustCompile(`(^|[.;]\s+)0\d{3}\s`)
	prdInline     = regexp.MustCompile(`\s*\bPRDs?(?: Part)? [A-Z0-9][\w./]*(?:,? [\d.]+)*`)
	ruleInline    = regexp.MustCompile(`\bRule \d+ `)
	strayMig      = regexp.MustCompile(`,?\s*\b0\d{3}\b`)

	spaceRun = regexp.MustCompile(`[ \t]{2,}`)
	spaceBef = regexp.MustCompile(`\s+([,;:.)])`)
	emptyPar = regexp.MustCompile(`\(\s*[,;]?\s*\)`)
	parOpen  = regexp.MustCompile(`\(\s+`)
	dupPunct = regexp.MustCompile(`([,;])\s*[,;]`)

	goQualified = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)*\.[a-z]*[A-Z][A-Za-z0-9]*$`)
	goExported  = regexp.MustCompile(`^(?:[A-Z][a-z0-9]+){2,}$`)
	goLower     = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+$`)
	goAcronym   = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*[a-z][A-Za-z0-9]*$`)
	goCall      = regexp.MustCompile(`^[A-Za-z_][\w.]*\(\)$`)
	repoPath    = regexp.MustCompile(`^\.?[A-Za-z_][\w.-]*(?:/[\w.*-]+)+/?$`)
	sourceFile  = regexp.MustCompile(`^[\w.-]+\.(go|sql|ya?ml|tsx?|sh|md|rs|swift|ps1|py|c|h|m)$`)
)

// text cleans one run of inline text.
func (c cleaner) text(s string) string {
	if s == "" {
		return s
	}
	s = engineersNotes.Replace(s)
	startsWithCode := strings.HasPrefix(s, "`")
	var spans []string
	s = codeSpan.ReplaceAllStringFunc(s, func(m string) string {
		spans = append(spans, m[1:len(m)-1])
		return "\x01" + strconv.Itoa(len(spans)-1) + "\x02"
	})
	internal := func(i int) bool { return c.internal(spans[i]) }

	// Parentheses, innermost first; a processed pair is held as \x03 \x04
	// so the loop ends.
	for {
		next := innerParens.ReplaceAllStringFunc(s, func(m string) string {
			kept := c.keepItems(m[1:len(m)-1], internal)
			if kept == "" {
				return ""
			}
			return "\x03" + kept + "\x04"
		})
		if next == s {
			break
		}
		s = next
	}
	s = strings.NewReplacer("\x03", "(", "\x04", ")").Replace(s)

	// Citations in running text.
	s = migrationWord.ReplaceAllStringFunc(s, func(m string) string {
		if m[0] == 'M' {
			return "A migration"
		}
		return "a migration"
	})
	s = checkIn.ReplaceAllString(s, "in the database schema")
	s = leadingMig.ReplaceAllString(s, "${1}An upgrade ")
	s = prdInline.ReplaceAllString(s, "")
	s = ruleInline.ReplaceAllString(s, "")
	s = strayMig.ReplaceAllString(s, "")

	s = placeholder.ReplaceAllStringFunc(s, func(m string) string {
		i, _ := strconv.Atoi(m[1 : len(m)-1])
		if internal(i) {
			return humanize(spans[i])
		}
		return "`" + spans[i] + "`"
	})

	for _, step := range []func(string) string{
		func(x string) string { return emptyPar.ReplaceAllString(x, "") },
		func(x string) string { return parOpen.ReplaceAllString(x, "(") },
		func(x string) string { return spaceRun.ReplaceAllString(x, " ") },
		func(x string) string { return spaceBef.ReplaceAllString(x, "$1") },
		func(x string) string { return dupPunct.ReplaceAllString(x, "$1") },
	} {
		s = step(s)
	}
	s = strings.TrimSpace(s)
	s = strings.TrimLeft(s, ",;: ")
	if startsWithCode && s != "" && !strings.HasPrefix(s, "`") {
		r := []rune(s)
		r[0] = unicode.ToUpper(r[0])
		s = string(r)
	}
	return s
}

// keepItems is a parenthesis's content without its citations, "" when it
// held nothing else.
func (c cleaner) keepItems(inner string, internal func(int) bool) string {
	seps := itemSep.FindAllString(inner, -1)
	items := itemSep.Split(inner, -1)
	var b strings.Builder
	for i, it := range items {
		// "PRD 7.12: apt, dnf" keeps what follows the label.
		it = refLabel.ReplaceAllString(strings.TrimSpace(it), "")
		if c.isCitation(strings.TrimSpace(it), internal) {
			continue
		}
		if b.Len() > 0 {
			b.WriteString(strings.TrimRight(seps[i-1], " ") + " ")
		}
		b.WriteString(strings.TrimSpace(it))
	}
	return b.String()
}

func (c cleaner) isCitation(it string, internal func(int) bool) bool {
	if it == "" || refPRD.MatchString(it) || refMigration.MatchString(it) || refRule.MatchString(it) || refNumber.MatchString(it) || refBare.MatchString(it) {
		return true
	}
	found := false
	rest := placeholder.ReplaceAllStringFunc(it, func(m string) string {
		i, _ := strconv.Atoi(m[1 : len(m)-1])
		if internal(i) {
			found = true
			return ""
		}
		return m
	})
	if !found {
		return false
	}
	rest = strings.TrimSpace(fillerWords.ReplaceAllString(rest, ""))
	// "the column is `json:\"-\"`": a statement about the code alone.
	return rest == "" || rest == "is" || strings.HasSuffix(rest, " is")
}

// internal reports whether a code span names the code base rather than
// something a customer sees or sets.
func (c cleaner) internal(span string) bool {
	switch {
	case span == "":
		return false
	case c.tables[span]:
		return true
	case strings.Contains(span, " "), strings.Contains(span, "://"), strings.HasPrefix(span, "/"):
		return false
	case keepVerbatim[span]:
		return false
	case strings.HasPrefix(span, "json:"):
		return true
	case goCall.MatchString(span), goQualified.MatchString(span), goExported.MatchString(span), goAcronym.MatchString(span) && hasTwoUpper(span),
		goLower.MatchString(span), sourceFile.MatchString(span):
		return true
	case repoPath.MatchString(span) && !strings.Contains(span, ":"):
		return true
	}
	if i := strings.IndexByte(span, '.'); i > 0 && c.tables[span[:i]] {
		return true
	}
	return false
}

// keepVerbatim are code-shaped names a customer meets on their own
// machines, kept as written.
var keepVerbatim = map[string]bool{"DataspaceDLPAgent": true, "SHA256": true}

func hasTwoUpper(s string) bool {
	n := 0
	for _, r := range s {
		if unicode.IsUpper(r) {
			n++
		}
	}
	return n >= 2
}

// humanize words a code name in plain language: "ErrHashBinding" is "hash
// binding error", "agent/patch/wol.go" is "wol", "security.yml" is
// "security pipeline".
func humanize(span string) string {
	span = strings.TrimSuffix(span, "()")
	span = strings.TrimSuffix(span, "/")
	suffix := ""
	if i := strings.LastIndexByte(span, '/'); i >= 0 {
		span = span[i+1:]
	}
	if m := sourceFile.FindStringSubmatch(span); m != nil {
		span = strings.TrimSuffix(span, "."+m[1])
		switch m[1] {
		case "yml", "yaml":
			suffix = " pipeline"
		case "sh", "ps1", "py":
			suffix = " script"
		case "md":
			suffix = " document"
		}
		if strings.HasSuffix(span, "_test") {
			span = strings.TrimSuffix(span, "_test")
			suffix = " test"
		}
	}
	var words []string
	for _, part := range strings.FieldsFunc(span, func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		words = append(words, splitCamel(part)...)
	}
	if len(words) > 1 {
		switch words[0] {
		case "err":
			words, suffix = words[1:], " error"
		case "test":
			words, suffix = words[1:], " test"
		}
	}
	if len(words) == 0 {
		return strings.TrimSpace(suffix)
	}
	return strings.Join(words, " ") + suffix
}

// splitCamel splits "MigrateDataDirs" into "migrate", "data", "dirs".
// A run of capitals stays one word ("TLSConfig" is "tls", "config").
func splitCamel(s string) []string {
	var out []string
	rs := []rune(s)
	start := 0
	for i := 1; i < len(rs); i++ {
		if unicode.IsUpper(rs[i]) && (unicode.IsLower(rs[i-1]) ||
			(i+1 < len(rs) && unicode.IsLower(rs[i+1]) && unicode.IsUpper(rs[i-1]))) {
			out = append(out, strings.ToLower(string(rs[start:i])))
			start = i
		}
	}
	if start < len(rs) {
		out = append(out, strings.ToLower(string(rs[start:])))
	}
	return out
}
