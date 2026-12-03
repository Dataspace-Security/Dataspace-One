package collectors

import "testing"

func TestALocalModelProcessIsRecognisedAndALookalikeIsNot(t *testing.T) {
	for _, name := range []string{"ollama", "OLLAMA.EXE", "LM Studio.exe", "llama-server"} {
		if !IsLocalModelProcess(name) {
			t.Errorf("%s was not recognised", name)
		}
	}
	for _, name := range []string{"", "python.exe", "NotOllama", "ollama.exe.bak", "ChatGPT.exe", "WINWORD.EXE"} {
		if IsLocalModelProcess(name) {
			t.Errorf("%s was recognised", name)
		}
	}
}
