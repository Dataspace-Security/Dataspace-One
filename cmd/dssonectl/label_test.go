package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
)

func TestLabelSetWritesASidecarLabelFloorReads(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")
	if err := os.WriteFile(target, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runLabelSet(nil, []string{target, "restricted"}); err != nil {
		t.Fatalf("set: %v", err)
	}

	got, ok := detection.LabelFloor(target)
	if !ok || got != detection.Restricted {
		t.Fatalf("LabelFloor(%s) = %+v, %v, want Restricted, true", target, got, ok)
	}
}

func TestLabelSetRejectsAnUnrecognisedLabel(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")
	if err := os.WriteFile(target, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runLabelSet(nil, []string{target, "TOP-SECRET"}); err == nil {
		t.Fatal("set: expected an error for an unrecognised label, got nil")
	}
	if _, err := os.Stat(target + detection.LabelFloorExt); !os.IsNotExist(err) {
		t.Fatalf("set: sidecar should not exist after a rejected label, stat err = %v", err)
	}
}

func TestLabelSetRefusesAMissingTargetFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "does-not-exist.txt")

	if err := runLabelSet(nil, []string{target, "internal"}); err == nil {
		t.Fatal("set: expected an error for a missing target file, got nil")
	}
	if _, err := os.Stat(target + detection.LabelFloorExt); !os.IsNotExist(err) {
		t.Fatalf("set: sidecar should not exist for a missing target, stat err = %v", err)
	}
}

func TestLabelClearRemovesTheSidecar(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")
	if err := os.WriteFile(target, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runLabelSet(nil, []string{target, "confidential"}); err != nil {
		t.Fatalf("set: %v", err)
	}

	if err := runLabelClear([]string{target}); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if _, ok := detection.LabelFloor(target); ok {
		t.Fatal("clear: LabelFloor still reports a floor after clear")
	}
}

func TestLabelClearOnAFileWithNoSidecarIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")

	if err := runLabelClear([]string{target}); err != nil {
		t.Fatalf("clear: expected no error clearing a nonexistent sidecar, got %v", err)
	}
}

func TestLabelShowOnAFileWithNoSidecarIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")

	if err := runLabelShow(nil, []string{target}); err != nil {
		t.Fatalf("show: expected no error for a file with no floor, got %v", err)
	}
}

func TestLabelSetIsCaseInsensitiveAndNormalises(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "memo.txt")
	if err := os.WriteFile(target, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runLabelSet(nil, []string{target, "PuBlIc"}); err != nil {
		t.Fatalf("set: %v", err)
	}

	raw, err := os.ReadFile(target + detection.LabelFloorExt)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); got != "PUBLIC\n" {
		t.Fatalf("sidecar contents = %q, want normalised %q", got, "PUBLIC\n")
	}
}
