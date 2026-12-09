package avexclusions

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite docs/AV_EXCLUSIONS.md, docs/av-exclusions/*.json and the version record")

const repo = "../.."

// fileName is an OS's JSON file name in docs/av-exclusions.
func fileName(os string) string {
	if os == MacOS {
		return "macos.json"
	}
	return os + ".json"
}

// TestPublishedFilesMatchTheList: the document and the JSON files in docs/
// are exactly what the package generates, so what an administrator reads in
// the repository is what the console serves.
func TestPublishedFilesMatchTheList(t *testing.T) {
	want := map[string][]byte{filepath.Join(repo, "docs", "AV_EXCLUSIONS.md"): []byte(Markdown(""))}
	for _, o := range OSes {
		b, err := JSON(o)
		if err != nil {
			t.Fatal(err)
		}
		want[filepath.Join(repo, "docs", "av-exclusions", fileName(o))] = b
	}
	for path, body := range want {
		if *update {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, body, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run go test ./internal/avexclusions -update)", path, err)
		}
		if !bytes.Equal(got, body) {
			t.Errorf("%s is out of date: run go test ./internal/avexclusions -update", path)
		}
	}
}

// TestVersionRisesWithTheContent: each list version has one content. A change
// to the list without raising Version fails here, even with -update, so a
// copy an administrator applied can always be told apart from a newer one.
func TestVersionRisesWithTheContent(t *testing.T) {
	var all []string
	for _, l := range All() {
		all = append(all, l.OS+":"+l.SHA256)
	}
	h := sha256.Sum256([]byte(strings.Join(all, "\n")))
	sum := hex.EncodeToString(h[:])
	path := filepath.Join("testdata", "versions.json")
	record := map[string]string{}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &record); err != nil {
			t.Fatal(err)
		}
	}
	key := strconv.Itoa(Version)
	if got, ok := record[key]; ok {
		if got != sum {
			t.Fatalf("the exclusion list changed but Version is still %d: raise Version, then run -update", Version)
		}
		return
	}
	if !*update {
		t.Fatalf("version %d is not recorded: run go test ./internal/avexclusions -update", Version)
	}
	record[key] = sum
	b, _ := json.MarshalIndent(record, "", "  ")
	if err := os.MkdirAll("testdata", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEveryVendorHasEntriesForEveryOS(t *testing.T) {
	for _, l := range All() {
		if len(l.Vendors) != 6 {
			t.Fatalf("%s: %d vendors", l.OS, len(l.Vendors))
		}
		for _, v := range l.Vendors {
			if len(v.Entries) == 0 || v.Where == "" {
				t.Errorf("%s/%s has no entries or no where", l.OS, v.ID)
			}
			for _, e := range v.Entries {
				if strings.Contains(e.Value, ".sys") && v.ID != "crowdstrike" {
					t.Errorf("%s/%s: the driver file is not a process: %s", l.OS, v.ID, e.Value)
				}
			}
		}
	}
	w, _ := For(Windows)
	var cs Vendor
	for _, v := range w.Vendors {
		if v.ID == "crowdstrike" {
			cs = v
		}
	}
	for _, e := range cs.Entries {
		if strings.Contains(e.Value, "C:") || strings.Contains(e.Value, "%") {
			t.Errorf("Falcon patterns have no drive letter or variables: %s", e.Value)
		}
	}
	if _, ok := For("plan9"); ok {
		t.Fatal("an unknown OS has a list")
	}
}
