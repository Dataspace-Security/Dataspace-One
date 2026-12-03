package collectors

// DefaultLocalModelProcesses names local inference programs. The match is
// the whole process name. A host that also does ordinary work, such as
// python.exe, is not on the list.
var DefaultLocalModelProcesses = []string{
	"ollama",
	"ollama.exe",
	"lmstudio",
	"LM Studio.exe",
	"llama-server",
	"llama-server.exe",
}

// IsLocalModelProcess reports whether process is one of those programs.
// An empty name does not match.
func IsLocalModelProcess(process string) bool {
	return IsAIDesktopProcess(process, DefaultLocalModelProcesses)
}
