package capabilities

import (
	"fmt"
	"strings"
)

func cell(l Level) string {
	switch l {
	case Enforce:
		return "**enforce**"
	case Monitor:
		return "monitor"
	}
	return "absent"
}

// Markdown is docs/SUPPORT_MATRIX.md.
func Markdown() string {
	var b strings.Builder
	b.WriteString(`# DSS One support matrix (PRD Part M)

Generated from ` + "`internal/capabilities`" + ` -- edit the table there, then run
` + "`go test ./internal/capabilities -run TestTheGeneratedFilesAreCurrent -update`" + `.
The console's per-channel coverage text reads the same table, so the two cannot disagree.

One cell per capability and operating system:

- **enforce** -- the endpoint carries the policy out: it stops, holds, clears or draws.
- monitor -- seen, classified and recorded, and an incident raised when the policy asks; a Block is
  recorded as "would have blocked" (or, for a file that already exists, moved to the vault after the fact).
- absent -- nothing on that system sees it; a rule never fires there.

The Windows minifilter and the macOS Endpoint Security extension build in CI but are not signed or loaded
(docs/ENFORCEMENT_SHIMS.md). Every Windows and macOS cell below is what user mode -- the agent service and the
per-user session helper -- does without them.
`)
	area := ""
	for _, r := range Matrix {
		if r.Area != area {
			area = r.Area
			fmt.Fprintf(&b, "\n## %s\n\n| Capability | Windows | macOS | Linux | Notes |\n|---|---|---|---|---|\n", area)
		}
		name := r.Name
		if r.Summary {
			name = "**" + name + "** (`" + r.Channel + "`)"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", name, cell(r.Windows), cell(r.MacOS), cell(r.Linux),
			strings.ReplaceAll(r.Note, "|", "\\|"))
	}
	return b.String()
}

// ConsoleTS is web/console/src/lib/supportMatrix.generated.ts: each
// channel's level per system, and whether it can ask the person.
func ConsoleTS() string {
	var b strings.Builder
	b.WriteString(`// Generated from internal/capabilities (the support matrix). Do not edit:
// change the table there and run
// go test ./internal/capabilities -run TestTheGeneratedFilesAreCurrent -update

export type SupportLevel = "enforce" | "monitor" | "absent";

export interface ChannelSupport {
  windows: SupportLevel;
  macos: SupportLevel;
  linux: SupportLevel;
  asks: boolean;
}

export const CHANNEL_SUPPORT: Record<string, ChannelSupport> = {
`)
	for _, r := range Matrix {
		if !r.Summary {
			continue
		}
		fmt.Fprintf(&b, "  %s: {\n    windows: %q,\n    macos: %q,\n    linux: %q,\n    asks: %t,\n  },\n",
			r.Channel, r.Windows, r.MacOS, r.Linux, r.Asks)
	}
	b.WriteString("};\n")
	return b.String()
}
