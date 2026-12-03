package detection

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// labelFileName matches tenant_labels_name_check. A custom label is a display
// name, the same string a sidecar carries.
var labelFileName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 _-]{1,62}$`)

// LoadLabels reads a workspace hierarchy for the standalone tools. Each line
// is a name and a rank, the rank last, so a name may contain spaces. Blank
// lines and lines starting with # are skipped. A built-in name is refused:
// those five already exist and must not be shadowed. At most 64 labels.
func LoadLabels(path string) ([]Label, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Label
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("detection: %s:%d needs a name and a rank", path, lineNo)
		}
		rankText := fields[len(fields)-1]
		name := strings.TrimSpace(strings.TrimSuffix(line, rankText))
		name = strings.TrimSpace(name)
		rank, err := strconv.Atoi(rankText)
		if err != nil || rank < 0 || rank > 1000 {
			return nil, fmt.Errorf("detection: %s:%d rank must be from 0 to 1000", path, lineNo)
		}
		if !labelFileName.MatchString(name) {
			return nil, fmt.Errorf("detection: %s:%d %q is not a label name", path, lineNo, name)
		}
		if _, builtIn := ParseLabelName(name); builtIn {
			return nil, fmt.Errorf("detection: %s:%d %q is a built-in label", path, lineNo, name)
		}
		key := strings.ToLower(name)
		if seen[key] {
			return nil, fmt.Errorf("detection: %s:%d %q is listed twice", path, lineNo, name)
		}
		seen[key] = true
		out = append(out, Label{Name: name, Rank: rank})
		if len(out) > 64 {
			return nil, fmt.Errorf("detection: %s has more than 64 labels", path)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
