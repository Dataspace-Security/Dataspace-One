// Package printjob keeps printer names already seen on a print event.
// It does not stamp a page.
package printjob

// Row is one printer. The page image is not a field.
type Row struct {
	Printer string `json:"printer"`
	Jobs    int    `json:"jobs"`
}

// Keep drops a blank name and a row that counted nothing.
func Keep(rows []Row) []Row {
	out := make([]Row, 0, len(rows))
	seen := map[string]struct{}{}
	for _, row := range rows {
		if row.Printer == "" || row.Jobs < 1 {
			continue
		}
		if _, ok := seen[row.Printer]; ok {
			continue
		}
		seen[row.Printer] = struct{}{}
		out = append(out, row)
		if len(out) == 100 {
			break
		}
	}
	return out
}
