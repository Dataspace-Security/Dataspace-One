package collectors

import "strings"

// DefaultAIDesktopProcesses names the standalone desktop AI-client
// executables this agent can recognise by process name alone -- the desktop
// equivalent of browser.DefaultAssistantHosts, and the same flat-list shape:
// no vendor metadata, just a name to match the foreground window's owning
// process against.
//
// Deliberately narrow. "Copilot inside Word/Excel/Outlook"
// (docs/features/03-ai-native-dlp.md's own framing of this gap) is not
// included: WINWORD.EXE, EXCEL.EXE and OUTLOOK.EXE are the foreground
// process for the overwhelming majority of ordinary office work that has
// nothing to do with an AI assistant, and tagging their traffic as
// ChannelAIPrompt would flood the ai_prompt channel with false positives on
// every unrelated copy-paste in Word. Distinguishing an actual Copilot pane
// interaction from ordinary use of the same host application needs a
// different, in-application signal this agent does not have today, not a
// process-name list -- so that half of the gap is left for whoever builds
// that signal, rather than approximated badly here. Only client apps whose
// entire purpose is talking to one AI vendor are named.
var DefaultAIDesktopProcesses = []string{
	"ChatGPT.exe",
	"Claude.exe",
	"Copilot.exe",
	// macOS (the app bundle's executable, as lsappinfo names it) and the
	// Linux desktop clients, for the session helper there.
	"ChatGPT",
	"Claude",
	"Copilot",
	"Perplexity",
	"claude-desktop",
	"chatgpt-desktop",
}

// IsAIDesktopProcess reports whether process names a known AI desktop
// client, case-insensitively -- Windows process names are compared without
// regard to case by the OS itself, and a policy author typing "chatgpt.exe"
// into a future custom list should not have to match the vendor's own
// capitalisation. An empty process name never matches: the foreground
// window could not be identified, which is a "don't know", not a "no".
func IsAIDesktopProcess(process string, known []string) bool {
	if process == "" {
		return false
	}
	for _, name := range known {
		if strings.EqualFold(name, process) {
			return true
		}
	}
	return false
}
