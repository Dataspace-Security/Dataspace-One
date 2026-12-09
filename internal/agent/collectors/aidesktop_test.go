package collectors

import "testing"

// TestIsAIDesktopProcessMatchesTheDefaultList. The property a real
// deployment actually relies on: the built-in list this package ships
// recognises itself.
func TestIsAIDesktopProcessMatchesTheDefaultList(t *testing.T) {
	for _, name := range DefaultAIDesktopProcesses {
		if !IsAIDesktopProcess(name, DefaultAIDesktopProcesses) {
			t.Errorf("%q, one of the package's own defaults, did not match its own list", name)
		}
	}
}

// TestIsAIDesktopProcessIsCaseInsensitive. Windows itself does not
// distinguish "ChatGPT.exe" from "chatgpt.exe" -- neither should this.
func TestIsAIDesktopProcessIsCaseInsensitive(t *testing.T) {
	cases := []string{"chatgpt.exe", "CHATGPT.EXE", "ChAtGpT.eXe"}
	for _, c := range cases {
		if !IsAIDesktopProcess(c, DefaultAIDesktopProcesses) {
			t.Errorf("IsAIDesktopProcess(%q, ...) = false, want true", c)
		}
	}
}

// TestIsAIDesktopProcessRejectsOrdinaryApplications -- the whole point of a
// narrow, named list rather than a broad heuristic: WINWORD.EXE and an
// ordinary browser must never classify as an AI desktop client, or every
// unrelated copy-paste in Word would misreport as ai_prompt traffic.
func TestIsAIDesktopProcessRejectsOrdinaryApplications(t *testing.T) {
	cases := []string{"WINWORD.EXE", "chrome.exe", "notepad.exe", "explorer.exe", ""}
	for _, c := range cases {
		if IsAIDesktopProcess(c, DefaultAIDesktopProcesses) {
			t.Errorf("IsAIDesktopProcess(%q, ...) = true, want false", c)
		}
	}
}

// TestIsAIDesktopProcessDoesNotMatchOnASubstring. "ChatGPT.exe" must not
// match "NotChatGPT.exe" or "ChatGPT.exe.bak" -- the same discipline
// browser.IsAssistant already applies to hostnames, applied here to process
// names: a substring match would let an unrelated or spoofed binary name
// slip through the same list a real client sits on.
func TestIsAIDesktopProcessDoesNotMatchOnASubstring(t *testing.T) {
	// "ChatGPT" alone is the macOS app's executable and is on the list in its
	// own right; these are near-misses of an entry, which must not match.
	cases := []string{"NotChatGPT.exe", "ChatGPT.exe.bak", "MyChatGPT.exe", "ChatGPTHelper", "chatgpt-desktop-old"}
	for _, c := range cases {
		if IsAIDesktopProcess(c, DefaultAIDesktopProcesses) {
			t.Errorf("IsAIDesktopProcess(%q, ...) = true, want false (substring match, not exact)", c)
		}
	}
}

// TestIsAIDesktopProcessWithAnEmptyKnownListNeverMatches -- a deployment
// that has emptied its own list (or a caller who forgot to pass one) must
// fail closed to "not an AI client," never panic on a nil/empty slice.
func TestIsAIDesktopProcessWithAnEmptyKnownListNeverMatches(t *testing.T) {
	if IsAIDesktopProcess("ChatGPT.exe", nil) {
		t.Error("an empty/nil known list matched something")
	}
	if IsAIDesktopProcess("ChatGPT.exe", []string{}) {
		t.Error("an empty known list matched something")
	}
}

// TestDefaultAIDesktopProcessesExcludesOfficeHosts documents, as an
// executable assertion rather than only a comment, the scope limit
// aidesktop.go's own doc comment states: Word/Excel/Outlook are never on
// this list, because they are the foreground process for ordinary work far
// more often than for a Copilot interaction, and this package has no
// in-application signal to tell the two apart.
func TestDefaultAIDesktopProcessesExcludesOfficeHosts(t *testing.T) {
	for _, officeHost := range []string{"WINWORD.EXE", "EXCEL.EXE", "OUTLOOK.EXE"} {
		if IsAIDesktopProcess(officeHost, DefaultAIDesktopProcesses) {
			t.Errorf("%q is on the default AI-desktop-client list; it must not be -- "+
				"see aidesktop.go's own comment on why", officeHost)
		}
	}
}

func TestDesktopAIAppsOnMacOSAndLinuxAreKnown(t *testing.T) {
	for _, p := range []string{"ChatGPT", "Claude", "claude-desktop", "ChatGPT.exe"} {
		if !IsAIDesktopProcess(p, DefaultAIDesktopProcesses) {
			t.Errorf("%s not recognised", p)
		}
	}
	for _, p := range []string{"gnome-text-editor", "TextEdit", ""} {
		if IsAIDesktopProcess(p, DefaultAIDesktopProcesses) {
			t.Errorf("%s recognised", p)
		}
	}
}
