package main

import (
	"fmt"
	"os"

	"github.com/dataspace-security/dlp/internal/detection"
)

// The user-applied classification side of dsctl: the write path
// docs/features/01-detection-classification.md names as the one thing this
// mechanism still lacks. detection.LabelFloor and the agent's decision loop
// and discovery scanner already read a <path>.dlplabel sidecar file; nothing
// in this repository created one before this file existed, so the only way
// one existed anywhere was a person hand-typing it, unchecked, into a text
// editor.

func labelUsage() {
	fmt.Fprint(os.Stderr, `dsctl label - user-applied classification sidecar files

Usage:
  dsctl label set <file> <PUBLIC|INTERNAL|CONFIDENTIAL|RESTRICTED>
  dsctl label show <file>
  dsctl label clear <file>

Writes, reads, or removes <file>.dlplabel -- the sidecar the agent's decision
loop and discovery scanner read as a floor on the label they would otherwise
assign, raising it, never lowering it. See docs/features/01-detection-classification.md
("User-applied classification").
`)
}

func runLabel(args []string) error {
	if len(args) == 0 {
		labelUsage()
		return fmt.Errorf("label: no subcommand")
	}
	switch args[0] {
	case "set":
		return runLabelSet(args[1:])
	case "show":
		return runLabelShow(args[1:])
	case "clear":
		return runLabelClear(args[1:])
	case "-h", "--help", "help":
		labelUsage()
		return nil
	default:
		labelUsage()
		return fmt.Errorf("label: unknown subcommand %q", args[0])
	}
}

func runLabelSet(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("set: usage: dsctl label set <file> <label>")
	}
	path, name := args[0], args[1]

	label, ok := detection.ParseLabelName(name)
	if !ok {
		return fmt.Errorf("set: %q is not one of PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED", name)
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("set: %w", err)
	}

	sidecar := path + detection.LabelFloorExt
	if err := os.WriteFile(sidecar, []byte(label.Name+"\n"), 0o644); err != nil {
		return fmt.Errorf("set: %w", err)
	}

	// Read it back through the exact reader the agent uses rather than
	// trusting the write: a sidecar this command cannot itself read back as
	// the label it just wrote is not one any agent will honour either.
	if got, ok := detection.LabelFloor(path); !ok || got != label {
		return fmt.Errorf("set: wrote %s but it did not read back as %s", sidecar, label.Name)
	}
	fmt.Printf("%s: floor set to %s\n", path, label.Name)
	return nil
}

func runLabelShow(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("show: usage: dsctl label show <file>")
	}
	path := args[0]

	label, ok := detection.LabelFloor(path)
	if !ok {
		fmt.Printf("%s: no label floor set\n", path)
		return nil
	}
	fmt.Printf("%s: %s (rank %d)\n", path, label.Name, label.Rank)
	return nil
}

func runLabelClear(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("clear: usage: dsctl label clear <file>")
	}
	path := args[0]

	sidecar := path + detection.LabelFloorExt
	if err := os.Remove(sidecar); err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("%s: no label floor set\n", path)
			return nil
		}
		return fmt.Errorf("clear: %w", err)
	}
	fmt.Printf("%s: floor cleared\n", path)
	return nil
}
