package detection

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadLabelsReadsAHierarchyAndRefusesABuiltin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "labels.txt")
	body := "# workspace hierarchy\nClient secret 5\n\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadLabels(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "Client secret" || got[0].Rank != 5 {
		t.Fatalf("labels = %+v", got)
	}
	bad := filepath.Join(dir, "bad.txt")
	if err := os.WriteFile(bad, []byte("RESTRICTED 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLabels(bad); err == nil {
		t.Fatal("a built-in name was accepted")
	}
}
